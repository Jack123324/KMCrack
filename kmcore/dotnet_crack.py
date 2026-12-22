# -*- coding: utf-8 -*-
""".NET 程序集卡密校验定位与 IL 补丁。

简单手段：找到验证卡密/授权的 bool/int 方法，把方法体直接改成 `return true;`
（Tiny 方法头 0A 17 2A = ldc.i4.1; ret）。不修改元数据表，只就地覆盖方法体开头。
"""
from __future__ import annotations

import re
import shutil
from pathlib import Path
from typing import Optional

import dnfile

from .common import CrackResult, safe_stem


# 方法名强关键词（出现即高置信）
STRONG_NAME_WORDS = [
    "license", "licence", "activation", "activate", "registered", "register",
    "vip", "premium", "trial", "expired", "expire", "cardkey", "checkcard",
    "checkkey", "verifykey", "verifycard", "validatekey", "checkauth",
    "verifyauth", "ispaid", "ispro", "isvalid", "serial", "unlock",
]
# 方法名弱关键词（需配合动词前缀或字符串证据）
WEAK_NAME_WORDS = [
    "card", "key", "auth", "valid", "member", "paid", "pro", "permission",
    "password", "code", "token", "sign", "check", "verif",
]
VERB_PREFIXES = ("check", "verify", "validate", "is", "has", "get", "ensure", "can", "should")

# 方法体内字符串证据关键词
STRING_EVIDENCE = [
    "卡密", "激活", "授权", "注册码", "激活码", "到期", "过期", "试用",
    "会员", "购买", "有效期", "未授权", "无效", "校验失败",
    "license", "licence", "activation", "activate", "serial", "expired",
    "trial", "unregistered", "not registered", "register", "vip", "premium",
    "invalid key", "valid key", "card key", "cardkey",
]

# 返回类型 element type
RET_VOID = 0x01
RET_BOOL = 0x02
RET_INTLIKE = {0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09}


def _skip_compressed(b: bytes, i: int) -> int:
    if i >= len(b):
        return i
    x = b[i]
    if x & 0x80 == 0:
        return i + 1
    if x & 0xC0 == 0x80:
        return i + 2
    if x & 0xE0 == 0xE0:
        return i + 4
    return i + 1


def parse_ret_type(raw: Optional[bytes]) -> Optional[int]:
    if not raw:
        return None
    b = bytes(raw)
    if len(b) < 3:
        return None
    i = 1
    try:
        if b[0] & 0x10:  # GENERIC
            i = _skip_compressed(b, i)
        i = _skip_compressed(b, i)  # param count
        if i >= len(b):
            return None
        return b[i]
    except Exception:
        return None


def _read_method_code(pe, rva: int) -> Optional[bytes]:
    if not rva:
        return None
    try:
        head = pe.get_data(rva, 1)
        if not head:
            return None
        b0 = head[0]
        if b0 & 0x3 == 0x2:  # tiny
            size = b0 >> 2
            return bytes(pe.get_data(rva + 1, size))
        if b0 & 0x3 == 0x3:  # fat
            hdr = bytes(pe.get_data(rva, 12))
            if len(hdr) < 12:
                return None
            flags = int.from_bytes(hdr[0:2], "little")
            hdr_size = ((flags >> 12) & 0xF) * 4
            code_size = int.from_bytes(hdr[4:8], "little")
            if hdr_size < 12 or code_size <= 0 or code_size > 4 * 1024 * 1024:
                return None
            return bytes(pe.get_data(rva + hdr_size, code_size))
    except Exception:
        return None
    return None


_LDSTR_RE = re.compile(rb"\x72(.{4})", re.DOTALL)


def _extract_ldstr_strings(pe, code: Optional[bytes]) -> list:
    """粗略扫描 IL 中 ldstr (0x72) 指令引用的用户字符串。仅用于关键词证据。"""
    if not code:
        return []
    out = []
    us = pe.net.user_strings
    try:
        us_size = us.sizeof()
    except Exception:
        us_size = 0
    for m in _LDSTR_RE.finditer(code):
        tok = int.from_bytes(m.group(1), "little")
        if (tok >> 24) != 0x70:
            continue
        off = tok & 0xFFFFFF
        if us_size and off >= us_size:
            continue
        try:
            item = us.get(off)
            val = getattr(item, "value", None)
            if isinstance(val, str) and val:
                out.append(val)
        except Exception:
            continue
    # 去重保持顺序
    seen = set()
    res = []
    for s in out:
        if s not in seen:
            seen.add(s)
            res.append(s)
    return res


def _method_name_candidate(name: str):
    n = (name or "").lower()
    if n in ("main", ".ctor", ".cctor", "tostring", "equals", "gethashcode", "finalize", "dispose"):
        return False, ""
    if n.startswith("get_") or n.startswith("set_"):
        # 属性访问器多半只读字段；除非名字强命中
        prop = n[4:]
        if any(w in prop for w in ("license", "activation", "registered", "vip", "premium", "cardkey", "trial", "expired", "ispro", "ispaid")):
            return True, "属性名强命中"
        return False, ""
    if any(w in n for w in STRONG_NAME_WORDS):
        return True, "方法名强命中"
    verb = any(n.startswith(p) or (p in n and p not in ("is", "has", "get", "can")) for p in VERB_PREFIXES)
    if verb and any(w in n for w in WEAK_NAME_WORDS):
        return True, "动词+名词组合"
    return False, ""


def _string_evidence(strings) -> list:
    hits = []
    for s in strings:
        low = s.lower()
        for kw in STRING_EVIDENCE:
            if kw.lower() in low:
                hits.append(s)
                break
    return hits


def analyze_and_patch(target: str, out_dir: str, auto: bool = True, log=None
                      ) -> tuple:
    """分析并补丁 .NET 程序集。返回 (CrackResult, 输出文件路径或 None)。"""
    res = CrackResult(target=target, kind="dotnet")

    def rlog(m):
        res.log(m)
        if log:
            log(m)

    target_path = Path(target)
    res.output_dir = out_dir
    out_dir_path = Path(out_dir)
    out_dir_path.mkdir(parents=True, exist_ok=True)

    # dotnet-apphost：处理同目录的 dll
    work_target = target_path
    if target_path.suffix.lower() in (".exe",) and not _has_clr(target_path):
        dll = target_path.with_suffix(".dll")
        if dll.exists() and _has_clr(dll):
            work_target = dll
            rlog(f"[*] {target_path.name} 是 apphost，实际程序集：{dll.name}")

    try:
        pe = dnfile.dnPE(str(work_target))
    except Exception as e:
        res.warn(f"dnfile 解析失败：{e}")
        return res, None
    if pe.net is None:
        res.warn("该文件没有 .NET 元数据")
        return res, None

    md = pe.net.mdtables
    methods = list(md.MethodDef.rows)
    rlog(f"[*] .NET 程序集：{work_target.name}，方法数 {len(methods)}")

    # 建立方法 row → 所属类型名
    type_of = {}
    try:
        for t in md.TypeDef.rows:
            tname = f"{str(t.TypeNamespace)}.{str(t.TypeName)}".strip(".")
            for mi in (t.MethodList or []):
                try:
                    row = getattr(mi, "row", None)
                    if row is not None:
                        type_of[id(row)] = tname
                    elif hasattr(mi, "row_index"):
                        type_of[int(mi.row_index)] = tname
                except Exception:
                    pass
    except Exception:
        pass

    candidates = []
    for idx, r in enumerate(methods):
        try:
            name = str(r.Name)
            rva = int(r.Rva)
        except Exception:
            continue
        if not rva:
            continue
        raw_sig = getattr(r.Signature, "value", None)
        ret = parse_ret_type(bytes(raw_sig) if raw_sig is not None else None)
        ret_ok = ret in RET_INTLIKE
        code = _read_method_code(pe, rva)
        strings = _extract_ldstr_strings(pe, code)
        ev = _string_evidence(strings)
        tname = type_of.get(id(r), "")
        name_ok, name_reason = _method_name_candidate(name)
        # 类名也作为辅助证据（含 License/Vip/Auth 等）
        tlow = tname.lower()
        class_strong = any(w in tlow for w in ("license", "vip", "activate", "activation", "cardkey", "auth", "克密"))
        score = 0
        reasons = []
        if name_ok:
            score += 2
            reasons.append(name_reason)
        if class_strong and name_ok:
            score += 1
            reasons.append("类名强相关")
        if ev:
            score += 2 if not name_ok else 1
            reasons.append(f"引用敏感字符串 {ev[:2]}")
        if ret == RET_BOOL:
            score += 1
        if ret in RET_INTLIKE and ret not in (RET_BOOL,):
            score += 0  # int 稍弱
        # 记录所有命中字符串的方法作为线索
        if ev:
            res.add_finding(
                "method",
                f"{tname}::{name}",
                f"返回类型 0x{ret:02x}，引用敏感字符串：{ev[:3]}，分数 {score}",
                "high" if score >= 4 else ("medium" if score >= 2 else "info"),
            )
        if not ret_ok:
            continue
        is_candidate = name_ok or (bool(ev) and ret == RET_BOOL)
        if is_candidate and score >= 2:
            candidates.append({
                "index": idx + 1,
                "name": name,
                "type": tname,
                "rva": rva,
                "ret": ret,
                "score": score,
                "reasons": reasons,
                "strings": strings[:4],
            })

    candidates.sort(key=lambda c: (-c["score"], c["index"]))
    rlog(f"[*] 候选验证方法 {len(candidates)} 个")
    for c in candidates[:20]:
        rlog(f"    - {c['type']}::{c['name']} 返回=0x{c['ret']:02x} 分数={c['score']}  [{'; '.join(c['reasons'])}]")

    if not candidates:
        res.warn("未发现高置信度的卡密/授权验证方法（可能已混淆或使用资源加密）")
        res.method = "未定位到可自动补丁的验证方法"
        return res, None

    # 自动补丁
    if auto:
        out_name = f"{safe_stem(str(target_path))}_cracked{target_path.suffix.lower() or '.exe'}"
        out_path = out_dir_path / out_name
        shutil.copyfile(work_target, out_path)
        data = bytearray(out_path.read_bytes())
        patched = []
        for c in candidates:
            if c["ret"] == RET_BOOL or c["ret"] in RET_INTLIKE:
                try:
                    off = pe.get_offset_from_rva(c["rva"])
                except Exception:
                    off = None
                if off is None or off <= 0 or off + 3 > len(data):
                    res.warn(f"方法 {c['name']} RVA 0x{c['rva']:x} 文件偏移无效，跳过")
                    continue
                old = bytes(data[off:off + 3])
                # tiny header: (code_size << 2) | 0x02，代码：ldc.i4.1 (0x17), ret (0x2A)
                data[off:off + 3] = bytes([0x0A, 0x17, 0x2A])
                patched.append(c)
                res.add_patch(
                    f"{c['type']}::{c['name']} @RVA 0x{c['rva']:x} / 文件偏移 0x{off:x}",
                    f"原字节 {old.hex()} -> 0a172a (ldc.i4.1; ret)。签名返回类型 0x{c['ret']:02x}，分数 {c['score']}",
                )
        if patched:
            out_path.write_bytes(bytes(data))
            res.output = str(out_path)
            res.ok = True
            res.method = "IL 方法体替换为 return true（覆盖方法开头 3 字节）"
            res.verify = "静态校验：已重写方法字节，可用 dnfile 复核或用 .NET 反编译器查看；运行验证需用户执行程序"
            if work_target != target_path:
                # apphost：把 dll 放回 exe 旁的同名位置不合适——输出目录中放 exe+dll
                shutil.copyfile(target_path, out_dir_path / target_path.name)
            rlog(f"[+] 已生成破解文件：{out_path}")
        else:
            res.warn("候选方法均未能写入补丁")
    else:
        res.method = "仅分析（未应用补丁）"
        for c in candidates:
            res.add_patch(
                f"{c['type']}::{c['name']} @RVA 0x{c['rva']:x}",
                "候选补丁点（未应用）return true",
                applied=False,
            )

    try:
        pe.close()
    except Exception:
        pass
    return res, res.output


def _has_clr(path: Path) -> bool:
    try:
        import pefile
        pe = pefile.PE(str(path), fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]]
        )
        com = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
        return com.VirtualAddress != 0 and com.Size != 0
    except Exception:
        return False
