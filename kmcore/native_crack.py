# -*- coding: utf-8 -*-
"""原生 PE 的卡密定位与启发式补丁。

简单手段：
  1. 若 UPX 加壳 → 自动 upx -d 脱壳
  2. 扫描卡密/授权关键词字符串（ASCII + UTF-16LE）
  3. 反汇编可执行节，找引用这些字符串的指令（RIP 相对 / 立即数 / 绝对地址）
  4. 在引用点附近找条件跳转 jcc，作为补丁候选；aggressive=True 时 NOP 掉这些 jcc
"""
from __future__ import annotations

import re
import shutil
import struct
from pathlib import Path

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

from .common import CrackResult, find_tool, run, safe_stem


KEYWORDS_ZH = ["卡密", "激活码", "激活", "授权码", "授权", "注册码", "注册", "到期", "过期",
               "试用", "会员", "购买", "未授权", "无效", "验证失败", "卡号", "密钥", "续费", "已破解"]
KEYWORDS_EN = ["license", "licence", "activation", "serial", "activate", "expired", "trial",
               "unregistered", "invalid key", "valid key", "card key", "registration",
               "register", "keygen", "not registered", "invalid license"]

ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")
UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
# UTF-8 串（含中文）：ASCII 与合法 UTF-8 多字节序列
UTF8_RE = re.compile(
    rb"(?:[\x20-\x7e]|[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3}){2,}"
)

JCC = {
    "je", "jne", "jz", "jnz", "ja", "jae", "jb", "jbe", "jg", "jge", "jl", "jle",
    "js", "jns", "jo", "jno", "jp", "jnp", "jcxz", "jecxz", "jrcxz",
}


RUNTIME_NOISE = ("runtime", "goroutine", "goos", "goarch", "gomem", "traceback",
                 "sync.", "internal/", "panic", "reflect.", "gopkg", "golang",
                 "godebug", "sched", "timer")


def _find_all(data: bytes, needle: bytes):
    pos = 0
    while True:
        i = data.find(needle, pos)
        if i < 0:
            return
        yield i
        pos = i + 1


def _ctx_text(data: bytes, i: int, kw: str, enc: str) -> str:
    """提取关键词附近的可读上下文。"""
    if enc == "utf16":
        lo = max(0, i - 60)
        hi = min(len(data), i + len(kw) * 2 + 60)
        raw = data[lo:hi]
        if len(raw) % 2:
            hi += 1
            raw = data[lo:hi]
        try:
            s = raw.decode("utf-16le", "ignore")
        except Exception:
            s = ""
    else:
        lo = i
        # 向左最多扩 40 字节，遇到非可打印 ASCII 停止
        while lo > 0 and i - lo < 40 and 0x20 <= data[lo - 1] < 0x7F:
            lo -= 1
        hi = i + len(kw.encode("utf-8"))
        while hi < len(data) and hi - (i + len(kw.encode("utf-8"))) < 40 and 0x20 <= data[hi] < 0x7F:
            hi += 1
        s = data[lo:hi].decode("utf-8", errors="replace")
    return s.replace("\r", " ").replace("\n", " ").strip()[:200]


def _is_noise(text: str, kw: str, enc: str) -> bool:
    low = text.lower()
    if any(n in low for n in RUNTIME_NOISE):
        return True
    stripped = text.strip()
    if enc != "utf16":
        # 纯英文标识符（无空格、无中文）且不是关键词本身 -> 符号名，噪声
        if not any(ord(c) > 127 for c in stripped) and " " not in stripped:
            if stripped.lower() != kw.lower():
                return True
    return False


def _is_word_boundary(data: bytes, i: int, ln: int) -> bool:
    def is_alpha(b):
        return (65 <= b <= 90) or (97 <= b <= 122) or b == 95
    left_ok = i == 0 or not is_alpha(data[i - 1])
    right_ok = i + ln >= len(data) or not is_alpha(data[i + ln])
    return left_ok and right_ok


SUCCESS_WORDS = ["成功", "欢迎", "已激活", "已授权", "已注册", "解锁", "success",
                 "activated", "welcome", "unlocked", "licensed", "registered"]
FAILURE_WORDS = ["无效", "失败", "过期", "到期", "未授权", "未激活", "未注册", "错误",
                 "请输入", "invalid", "expired", "fail", "unregistered", "not activated"]


def _polarity(text: str) -> str:
    low = text.lower()
    if any(w in text or w in low for w in FAILURE_WORDS):
        return "failure"
    if any(w in text or w in low for w in SUCCESS_WORDS):
        return "success"
    return "unknown"


def _kw_in_text(s: str):
    low = s.lower()
    for kw in KEYWORDS_ZH:
        if kw in s:
            return kw
    for kw in KEYWORDS_EN:
        if kw in low:
            return kw
    return None


def _scan_string_descriptors(data: bytes, pe) -> dict:
    """扫描 (ptr, len) 字符串描述符（Go 的 string header 等），
    若它指向的字符串含关键词，则把描述符地址也作为引用目标（alias）。
    返回 {descriptor_va: string_info}。
    """
    out = {}
    image_base = pe.OPTIONAL_HEADER.ImageBase
    is64 = pe.FILE_HEADER.Machine == 0x8664
    fmt = "<QQ" if is64 else "<II"
    size = 16 if is64 else 8
    n = len(data)
    for i in range(0, n - size + 1, 8):
        try:
            ptr, ln = struct.unpack_from(fmt, data, i)
        except Exception:
            continue
        if ln == 0 or ln > 512:
            continue
        if ptr < image_base or ptr - image_base > 0x40000000:
            continue
        try:
            off = pe.get_offset_from_rva(ptr - image_base)
        except Exception:
            continue
        if off is None or off < 0 or off + ln > n:
            continue
        raw = data[off:off + ln]
        try:
            s = raw.decode("utf-8")
        except Exception:
            continue
        kw = _kw_in_text(s)
        if not kw:
            continue
        try:
            dva = image_base + pe.get_rva_from_offset(i)
        except Exception:
            continue
        out[dva] = {"text": s[:200], "offset": int(ptr - image_base), "va": dva,
                    "kw": kw, "enc": "descriptor", "str_va": ptr, "polarity": _polarity(s)}
    return out


def _extract_interesting_strings(data: bytes, pe) -> list:
    """按关键词字节精确搜索（UTF-8 / ASCII 与 UTF-16LE），命中位置即 VA。"""
    out = []
    seen_va = set()
    image_base = pe.OPTIONAL_HEADER.ImageBase

    def add(pos, kw, enc):
        try:
            va = image_base + pe.get_rva_from_offset(pos)
        except Exception:
            return
        if va in seen_va:
            return
        if enc == "utf16":
            # pos 必须是 2 字节对齐的关键词串（粗略要求前一个字节为 0 或偶数对齐）
            if pos % 2 != 0:
                return
        text = _ctx_text(data, pos, kw, enc)
        if not text or _is_noise(text, kw, enc):
            return
        seen_va.add(va)
        out.append({"text": text[:200], "offset": pos, "va": va, "kw": kw, "enc": enc,
                    "polarity": _polarity(text)})

    for kw in KEYWORDS_ZH + KEYWORDS_EN:
        # UTF-8 / ASCII
        needle = kw.encode("utf-8")
        for i in _find_all(data, needle):
            if all(ord(c) < 128 for c in kw):
                if not _is_word_boundary(data, i, len(needle)):
                    continue
            add(i, kw, "utf8")
        # UTF-16LE（Windows 原生程序常见）
        needle16 = kw.encode("utf-16le")
        for i in _find_all(data, needle16):
            if all(ord(c) < 128 for c in kw):
                # UTF-16 字符边界简单判断：前后 2 字节字符不是字母
                prev = data[i - 2:i] if i >= 2 else b""
                nxt = data[i + len(needle16):i + len(needle16) + 2]
                if prev and prev[1:2] == b"\x00" and (65 <= prev[0] <= 90 or 97 <= prev[0] <= 122):
                    continue
                if nxt and nxt[1:2] == b"\x00" and (65 <= nxt[0] <= 90 or 97 <= nxt[0] <= 122):
                    continue
            add(i, kw, "utf16")
    return out


def _disasm_refs(data: bytes, pe, va2str: dict, before=24, after=14):
    """单遍反汇编可执行节：找引用命中字符串的指令，并收集引用前后附近的条件跳转。

    返回 (refs, total_insns)。refs 中每个元素带 'jcc' 列表。
    """
    from collections import deque

    image_base = pe.OPTIONAL_HEADER.ImageBase
    is64 = pe.FILE_HEADER.Machine == 0x8664
    md = Cs(CS_ARCH_X86, CS_MODE_64 if is64 else CS_MODE_32)
    md.detail = True
    md.skipdata = True

    refs = []
    total_insns = 0

    for sec in pe.sections:
        try:
            chars = sec.Characteristics
        except Exception:
            continue
        if not (chars & 0x20000000):  # IMAGE_SCN_MEM_EXECUTE
            continue
        try:
            code = sec.get_data()
        except Exception:
            continue
        if not code:
            continue
        base_va = image_base + sec.VirtualAddress
        window = deque(maxlen=before + 1)   # (addr, size, mnemonic, seq)
        pending = []                         # [{'ref': ref, 'remaining': int, 'seq': int}]
        seq = 0
        for insn in md.disasm(code, base_va):
            # 当前指令若是条件跳转，记录其跳转目标
            cur_target = None
            if insn.mnemonic in JCC:
                try:
                    if insn.operands and insn.operands[0].type == X86_OP_IMM:
                        cur_target = insn.operands[0].imm & 0xFFFFFFFFFFFFFFFF
                except Exception:
                    cur_target = None

            # 1) 为前面引用补 after 范围内的 jcc
            if pending:
                for p in list(pending):
                    p["remaining"] -= 1
                    if insn.mnemonic in JCC:
                        p["ref"]["jcc"].append({
                            "addr": insn.address, "size": insn.size,
                            "mnemonic": insn.mnemonic, "delta": seq - p["seq"],
                            "target": cur_target,
                        })
                    if p["remaining"] <= 0:
                        pending.remove(p)

            # 2) 判断当前指令是否引用命中字符串
            targets = []
            try:
                for op in insn.operands:
                    if op.type == X86_OP_MEM:
                        if is64 and op.mem.base == X86_REG_RIP:
                            targets.append((insn.address + insn.size + op.mem.disp) & 0xFFFFFFFFFFFFFFFF)
                        elif op.mem.base == 0 and op.mem.index == 0 and op.mem.disp:
                            targets.append(op.mem.disp & 0xFFFFFFFFFFFFFFFF)
                    elif op.type == X86_OP_IMM:
                        targets.append(op.imm & 0xFFFFFFFFFFFFFFFF)
            except Exception:
                pass
            hit = None
            for t in targets:
                if t in va2str:
                    hit = va2str[t]
                    break
            if hit is not None:
                ref = {
                    "insn_addr": insn.address, "mnemonic": insn.mnemonic, "op_str": insn.op_str,
                    "str": hit, "sec": sec.Name.rstrip(b"\x00").decode("ascii", "ignore"),
                    "jcc": [],
                }
                # 引用之前的 jcc（window 中最近 before 条）
                for (a, size, mn, sq, tg) in window:
                    if mn in JCC:
                        ref["jcc"].append({
                            "addr": a, "size": size, "mnemonic": mn,
                            "delta": sq - seq, "target": tg,
                        })
                refs.append(ref)
                pending.append({"ref": ref, "remaining": after, "seq": seq})

            window.append((insn.address, insn.size, insn.mnemonic, seq, cur_target))
            seq += 1
            total_insns += 1
    return refs, total_insns


def _decide_branch_patches(refs, jcc_all):
    """按提示文本极性推理每个候选 jcc 的补丁方向。

    规则：
      - jcc 跳转目标路径上引用了“成功/欢迎/已激活”类文本，fallthrough 路径引用了“无效/失败/过期”类文本
        → 把条件跳转改成无条件 jmp（force_jump），强制走成功路径
      - 反过来（目标路径是失败、fallthrough 是成功）
        → 把条件跳转 NOP 掉（nop），让执行继续走到成功路径
    其余情况不自动处理，仅保留候选。
    """
    from bisect import bisect_left

    ref_points = sorted((r["insn_addr"], r["str"].get("polarity", "unknown")) for r in refs)
    addrs = [p[0] for p in ref_points]

    def pol_in(start, span=32):
        i = bisect_left(addrs, start)
        pol = set()
        while i < len(ref_points) and ref_points[i][0] <= start + span:
            if ref_points[i][1] != "unknown":
                pol.add(ref_points[i][1])
            i += 1
        return pol

    decisions = []
    seen = set()
    for j in jcc_all:
        tgt = j.get("target")
        if not tgt or j["addr"] in seen:
            continue
        if abs(tgt - j["addr"]) > 0x2000:
            continue
        fall = j["addr"] + j["size"]
        tp = pol_in(tgt)
        # 目标路径直接通向“成功”提示 -> 强制跳过去
        if "success" in tp and "failure" not in tp:
            mode = "force_jump"
        # 目标路径直接通向“失败/无效/过期”提示 -> 不跳，继续往下走
        elif "failure" in tp and "success" not in tp:
            mode = "nop"
        else:
            mode = None
        if mode:
            decisions.append((j, mode))
            seen.add(j["addr"])
    return decisions


def _patch_one_jcc(data: bytearray, pe, j, mode):
    """写入一处 jcc 补丁。返回 (offset, 原字节, 新字节) 或 None。"""
    try:
        off = pe.get_offset_from_rva(j["addr"] - pe.OPTIONAL_HEADER.ImageBase)
    except Exception:
        return None
    if off is None or off <= 0 or off >= len(data):
        return None
    old = data[off]
    if 0x70 <= old <= 0x7F:  # short jcc rel8
        if off + 1 >= len(data):
            return None
        oldb = bytes(data[off:off + 2])
        new = bytes([0xEB, oldb[1]]) if mode == "force_jump" else b"\x90\x90"
        data[off:off + 2] = new
        return off, oldb, new
    if old == 0x0F and off + 5 < len(data) and 0x80 <= data[off + 1] <= 0x8F:
        oldb = bytes(data[off:off + 6])
        disp = struct.unpack_from("<i", oldb, 2)[0]
        if mode == "force_jump":
            # 0F 8x rel32 变 E9 rel32' + 90（长度相同；rel32 相对下一条指令，位移 +1）
            new = b"\xE9" + struct.pack("<i", disp + 1) + b"\x90"
        else:
            new = b"\x90" * 6
        data[off:off + 6] = new
        return off, oldb, new
    return None


def _analyze_pe(pe_path: Path, res: CrackResult, aggressive: bool, depth: int = 0):
    """对已脱壳的 PE 做字符串/引用分析并（可选）打补丁。返回 (被分析的 PE 路径, 候选数)"""
    try:
        pe = pefile.PE(str(pe_path), fast_load=True)
        pe.parse_data_directories()
    except Exception as e:
        res.warn(f"PE 解析失败：{e}")
        return pe_path, 0
    try:
        data = pe_path.read_bytes()
        # 1) 字符串
        strings = _extract_interesting_strings(data, pe)
        res.log(f"[*] 命中关键词的字符串 {len(strings)} 条")
        for s in strings[:40]:
            res.add_finding("string", f"VA 0x{s['va']:x} / 文件偏移 0x{s['offset']:x}",
                            f"[{s['kw']}] {s['text']}", "medium")
        # (ptr,len) 字符串描述符（Go string header 等）
        aliases = _scan_string_descriptors(data, pe)
        res.log(f"[*] 命中关键词的字符串描述符 {len(aliases)} 个")
        for s in list(aliases.values())[:20]:
            res.add_finding("string", f"VA 0x{s['va']:x}（字符串描述符，指向 0x{s['str_va']:x}）",
                            f"[{s['kw']}] {s['text']}", "medium")
        va2str = {s["va"]: s for s in strings}
        va2str.update(aliases)
        if not va2str:
            res.warn("未发现卡密/授权相关字符串（可能已加密/混淆）")
            return pe_path, 0

        # 2) 引用
        refs, total = _disasm_refs(data, pe, va2str)
        res.log(f"[*] 反汇编指令 {total} 条，命中字符串引用 {len(refs)} 处")
        for r in refs[:40]:
            res.add_finding("ref", f"VA 0x{r['insn_addr']:x} ({r['mnemonic']} {r['op_str']})",
                            f"引用字符串 [{r['str']['kw']}] {r['str']['text'][:80]}", "medium")
        if not refs:
            res.warn("未找到关键字符串的引用（可能是间接引用或字符串已加密）")
            return pe_path, 0

        # 3) 附近 jcc
        jcc_all = []
        for r in refs:
            for j in r.get("jcc", []):
                jj = dict(j)
                jj["text"] = r["str"]["text"]
                jcc_all.append(jj)
        res.log(f"[*] 引用点附近的候选条件跳转 {len(jcc_all)} 个")
        for j in jcc_all[:30]:
            res.add_finding("candidate", f"VA 0x{j['addr']:x} ({j['mnemonic']})",
                            f"候选补丁点（距离引用 {j['delta']:+d} 条指令），关联：{j['text'][:60]}", "low")
        if not jcc_all:
            return pe_path, 0

        # 4) aggressive 时按提示文本极性打补丁
        if aggressive:
            decisions = _decide_branch_patches(refs, jcc_all)
            res.log(f"[*] 极性推理得到可自动补丁的条件跳转 {len(decisions)} 个")
            if decisions:
                out_name = pe_path.stem + "_cracked" + pe_path.suffix
                out_path = Path(res.output_dir) / out_name
                shutil.copyfile(pe_path, out_path)
                data2 = bytearray(out_path.read_bytes())
                n = 0
                for j, mode in decisions:
                    r = _patch_one_jcc(data2, pe, j, mode)
                    if not r:
                        continue
                    off, oldb, new = r
                    n += 1
                    action = "条件跳转改无条件 jmp（强制走成功路径）" if mode == "force_jump" else "NOP 条件跳转（跳过失败路径）"
                    res.add_patch(
                        f"VA 0x{j['addr']:x} / 文件偏移 0x{off:x} ({j['mnemonic']})",
                        f"{action}；{oldb.hex()} -> {new.hex()}；关联提示：{j.get('text', '')[:40]}",
                    )
                if n:
                    out_path.write_bytes(bytes(data2))
                    res.output = str(out_path)
                    res.ok = True
                    res.log(f"[+] 已应用 {n} 处补丁 -> {out_path}")
    finally:
        try:
            pe.close()
        except Exception:
            pass
    return pe_path, len(jcc_all)


def analyze_and_patch(target: str, out_dir: str, auto: bool = True, aggressive: bool = None, log=None):
    res = CrackResult(target=target, kind="native")
    def rlog(m):
        res.log(m)
        if log:
            log(m)

    if aggressive is None:
        # 原生 PE 的 NOP 启发式默认不自动应用（容易误伤程序逻辑，风险高）
        aggressive = False

    target_path = Path(target).resolve()
    out_dir_path = Path(out_dir).resolve()
    out_dir_path.mkdir(parents=True, exist_ok=True)
    res.output_dir = str(out_dir_path)

    work_target = target_path
    # UPX 脱壳
    try:
        pe = pefile.PE(str(target_path), fast_load=True)
        is_upx = any((sec.Name or b"").upper().startswith(b"UPX") for sec in pe.sections)
        pe.close()
    except Exception:
        is_upx = False

    if is_upx:
        upx = find_tool("upx")
        if not upx:
            res.warn("检测到 UPX 加壳，但未找到 upx 工具，无法脱壳")
        else:
            unpacked = out_dir_path / (safe_stem(str(target_path)) + "_unpacked.exe")
            rlog("[*] 检测到 UPX，尝试 upx -d 脱壳 ...")
            rc, out, err = run([upx, "-d", "-f", "-o", str(unpacked), str(target_path)],
                               timeout=300, log=rlog)
            if rc == 0 and unpacked.exists():
                work_target = unpacked
                res.log(f"[+] 脱壳成功：{unpacked}")
                res.add_finding("unpack", str(unpacked), "UPX 已自动脱壳（upx -d）", "high")
            else:
                res.warn(f"UPX 脱壳失败：{(err or out)[-300:]}")

    try:
        pe_path, n_cand = _analyze_pe(work_target, res, aggressive)
    except Exception as e:
        res.warn(f"分析异常：{e}")
        return res, res.output

    if res.ok:
        res.method = "关键词字符串定位（含指针描述符）+ 提示文本极性推理 + 分支方向补丁（启发式）"
        res.verify = "补丁已写入（静态）；需运行破解后程序验证实际行为"
    elif n_cand:
        res.method = "关键词字符串定位 + 条件跳转候选（未应用补丁）"
        res.verify = "未执行"
    else:
        res.method = "仅完成字符串/引用分析"
        res.verify = "未执行"
    return res, res.output
