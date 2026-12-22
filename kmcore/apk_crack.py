# -*- coding: utf-8 -*-
"""APK 卡密破解：smali 验证方法 patch + 启动页绕过 + 重签名 + Frida 脚本生成。

简单手段（按顺序自动尝试）：
  1. 找返回 boolean/int 的验证方法（checkVip / isLicenseValid / verifyKey ...）→ 强制返回 true
  2. 若启动 Activity 是授权/卡密页（Gate/Vip/Activation ...）且有主界面 → 把 LAUNCHER 转给主界面
  3. 额外把完整性校验方法（verifyIntegrity / verifySelf ...）强制返回 true，避免改包后校验失败
  4. 生成 Frida hook 脚本，供不改包直接动态绕过
"""
from __future__ import annotations

import re
import shutil
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import List, Optional

from .common import CrackResult, find_tool, run, app_dir, safe_stem


ANDROID_NS = "http://schemas.android.com/apk/res/android"
A = "{%s}" % ANDROID_NS
ET.register_namespace("android", ANDROID_NS)

# 候选方法名关键词
STRONG_WORDS = [
    "license", "licence", "activation", "activate", "registered", "register",
    "vipcheck", "checkvip", "isvip", "vip", "premium", "ispro", "ispaid",
    "cardkey", "checkcard", "checkkey", "verifykey", "verifycard", "validatekey",
    "checkauth", "verifyauth", "isvalidkey", "validkey", "checkcode", "verifycode",
    "checkmember", "membervalid", "isactivated", "islicensed", "isvalid",
]
MID_WORDS = [
    "key", "card", "code", "serial", "trial", "expired", "expire", "member",
    "auth", "valid", "unlock", "pro", "vip", "permission", "login",
]
VERB_PREFIXES = ("check", "verify", "validate", "is", "has", "can", "get", "ensure")
EXCLUDE_WORDS = [
    "trust", "ssl", "cert", "hostname", "fingerprint", "permission", "network",
    "wifi", "imei", "root", "emulator", "debug", "checkenv", "checkserver",
    "checkclient", "checkcalling", "checkself",
]
# 完整性/签名自校验（修改 APK 后需要它返回 true）
INTEGRITY_WORDS = ["integrity", "verifyself", "selfcheck", "checksignature", "verifyapk", "sigcheck"]

# 授权页命名特征（用于启动页绕过）
AUTH_ACTIVITY_WORDS = ["gate", "vip", "auth", "activat", "license", "licence", "login", "verify", "register", "pay", "check"]
MAIN_ACTIVITY_WORDS = ["main", "home", "index", "start", "splash", "welcome"]


def _strip_comment(line: str) -> str:
    i = line.find("#")
    return line[:i] if i != -1 else line


def _parse_method_header(header: str):
    """从 .method 头解析 (name, ret, is_native_or_abstract)。"""
    s = _strip_comment(header).strip()
    if not s.startswith(".method"):
        return None
    s = s[len(".method"):].strip()
    native_abstract = bool(re.search(r"\b(native|abstract)\b", s))
    m = re.search(r"\(([^)]*)\)\s*(\S+)", s)
    if not m:
        return None
    ret = m.group(2)
    before = s[:m.start()].strip().split()
    if not before:
        return None
    name = before[-1]
    return name, ret, native_abstract


def _match_category(name: str, cls_short: str):
    """判断方法是否属于卡密/授权验证候选。返回 (是否候选, 类别, 理由)。"""
    n = (name or "").lower()
    cls = (cls_short or "").lower()
    if n in ("<init>", "<clinit>", "tostring", "equals", "hashcode", "finalize"):
        return False, "", ""
    if any(w in n for w in EXCLUDE_WORDS):
        return False, "", ""
    if any(w in n for w in INTEGRITY_WORDS):
        return True, "integrity", "完整性/签名校验（辅助绕过）"
    if any(w in n for w in STRONG_WORDS):
        for w in STRONG_WORDS:
            if w in n:
                return True, "license", f"方法名含强关键词 {w}"
    verb = any(n.startswith(p) or (p in n and p not in ("is", "has", "can", "get")) for p in VERB_PREFIXES)
    if verb and any(w in n for w in MID_WORDS):
        return True, "license", "动词+名词组合"
    class_hit = any(w in cls for w in ("vip", "license", "licence", "activation", "cardkey", "auth", "gate"))
    if class_hit and verb and ("valid" in n or "key" in n or "card" in n or "vip" in n or "auth" in n or "ok" == n):
        return True, "license", "验证类 + 检查方法"
    return False, "", ""


def _find_smali_files(decoded_dir: Path) -> List[Path]:
    files = []
    for d in sorted(decoded_dir.glob("smali*")):
        if d.is_dir():
            files.extend(sorted(d.rglob("*.smali")))
    return files


def _process_smali(decoded_dir: Path, res: CrackResult, auto: bool):
    """扫描并 patch smali 验证方法。返回候选清单 [{cls,name,ret,category,reason,patched}]"""
    smali_files = _find_smali_files(decoded_dir)
    res.log(f"[*] smali 文件数：{len(smali_files)}")
    candidates = []
    file_cache = {}

    for f in smali_files:
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        lines = text.splitlines(keepends=True)
        cls = ""
        mcls = re.search(r"^\.class\s+.*?(L[^\s;]+;)", text, re.M)
        if mcls:
            cls = mcls.group(1)[1:-1].replace("/", ".")
        cls_short = cls.split(".")[-1] if cls else ""

        i = 0
        changed = False
        blocks = []  # (start, end, header)
        while i < len(lines):
            line = lines[i].strip()
            if line.startswith(".method "):
                start = i
                j = i + 1
                while j < len(lines) and not lines[j].strip().startswith(".end method"):
                    j += 1
                blocks.append((start, min(j, len(lines) - 1)))
                i = j + 1
            else:
                i += 1

        # 字符串线索（报告用）
        for k, line in enumerate(lines):
            if "const-string" in line and ("卡密" in line or "http://" in line or "https://" in line):
                if "卡密" in line:
                    res.add_finding("string", f"{cls or f.name}:{k+1}", line.strip()[:160], "info")

        file_candidates = []
        for (s, e) in blocks:
            header = lines[s].strip()
            parsed = _parse_method_header(header)
            if not parsed:
                continue
            name, ret, native_abstract = parsed
            ok, category, reason = _match_category(name, cls_short)
            if not ok:
                continue
            if ret not in ("Z", "I"):
                continue
            entry = {
                "cls": cls,
                "name": name,
                "ret": ret,
                "category": category,
                "reason": reason,
                "native": native_abstract,
                "file": str(f),
                "line": s + 1,
                "patched": False,
            }
            if native_abstract:
                res.add_finding("method", f"{cls}::{name}", f"候选({category}) 但为 native/abstract，无法 smali 补丁", "medium")
                continue
            file_candidates.append(entry)

        if file_candidates and auto:
            # 从后往前替换方法块，避免行号偏移
            for entry in sorted(file_candidates, key=lambda x: -x["line"]):
                # 重新定位块
                s = entry["line"] - 1
                e = s
                while e < len(lines) and not lines[e].strip().startswith(".end method"):
                    e += 1
                if e >= len(lines):
                    continue
                header_line = lines[s]
                new_block = (
                    header_line.rstrip("\r\n")
                    + "\n    .locals 1\n    const/4 v0, 0x1\n    return v0\n.end method\n"
                )
                lines[s:e + 1] = [new_block]
                entry["patched"] = True
                changed = True
                res.add_patch(
                    f"{cls}::{entry['name']}（{entry['file']}:{entry['line']}）",
                    f"[{entry['category']}] {entry['reason']}；返回类型 {entry['ret']}，方法体替换为 .locals 1 / const/4 v0, 0x1 / return v0",
                )
        if changed:
            f.write_text("".join(lines), encoding="utf-8")
        candidates.extend(file_candidates)

    if candidates:
        for c in candidates[:40]:
            res.log(f"    - {c['cls']}::{c['name']} ret={c['ret']} [{c['category']}] {c['reason']}")
    else:
        res.log("[*] 未找到可 patch 的 smali 验证方法（可能是加固/在线验证/字符串加密）")
    return candidates


# ------------------------------------------------------------------ Manifest

def _launcher_and_activities(manifest_path: Path):
    tree = ET.parse(manifest_path)
    root = tree.getroot()
    pkg = root.get("package", "")
    app = root.find("application")
    if app is None:
        return tree, root, pkg, None, []

    def comps():
        out = []
        for tag in ("activity", "activity-alias"):
            for el in app.findall(tag):
                out.append(el)
        return out

    launcher = None
    launcher_filter = None
    for el in comps():
        for flt in el.findall("intent-filter"):
            actions = [a.get(A + "name", "") for a in flt.findall("action")]
            cats = [c.get(A + "name", "") for c in flt.findall("category")]
            if ("android.intent.action.MAIN" in actions and
                    "android.intent.category.LAUNCHER" in cats):
                launcher = el
                launcher_filter = flt
                break
        if launcher is not None:
            break
    return tree, root, pkg, (launcher, launcher_filter), comps()


def _full_activity_name(pkg: str, name: str) -> str:
    if not name:
        return ""
    if name.startswith("."):
        return pkg + name
    if "." not in name:
        return pkg + "." + name
    return name


def _bypass_launcher(manifest_path: Path, res: CrackResult, auto: bool):
    """启动页绕过：授权/卡密页是 launcher 时，把 LAUNCHER 转给主 Activity。"""
    try:
        tree, root, pkg, (launcher, flt), comps = _launcher_and_activities(manifest_path)
    except Exception as e:
        res.warn(f"Manifest 解析失败：{e}")
        return False
    if launcher is None:
        return False
    lname = launcher.get(A + "name", "")
    lfull = _full_activity_name(pkg, lname)
    lshort = lfull.split(".")[-1].lower()
    has_auth_word = any(w in lshort for w in AUTH_ACTIVITY_WORDS)
    res.add_finding("launcher", lfull, f"当前 LAUNCHER Activity（包名 {pkg}）", "info")
    if not has_auth_word:
        res.log(f"[*] 启动页 {lfull} 不像授权页，跳过启动页绕步")
        return False

    # 找主 Activity
    candidates = []
    for el in comps:
        name = el.get(A + "name", "")
        full = _full_activity_name(pkg, name)
        short = full.split(".")[-1].lower()
        if full == lfull:
            continue
        if any(w in short for w in AUTH_ACTIVITY_WORDS):
            continue
        score = 0
        if "main" in short:
            score += 2
        if any(w in short for w in MAIN_ACTIVITY_WORDS):
            score += 1
        if el.tag.endswith("activity") and score > 0:
            candidates.append((score, el, full))
    candidates.sort(key=lambda x: -x[0])
    if not candidates:
        res.log("[*] 未找到可替换的主 Activity，跳过启动页绕过")
        return False
    _, target, tfull = candidates[0]
    if not auto:
        res.add_patch(f"Manifest LAUNCHER: {lfull} -> {tfull}", "启动页绕过（未应用）", applied=False)
        return False

    # 备份 manifest
    bak = manifest_path.with_suffix(".xml.kmcrack.bak")
    try:
        if not bak.exists():
            shutil.copyfile(manifest_path, bak)
    except Exception:
        pass

    # 从 launcher 移除该 intent-filter，加到 target
    try:
        launcher.remove(flt)
        target.append(flt)
        target.set(A + "exported", "true")
        tree.write(manifest_path, encoding="utf-8", xml_declaration=True)
    except Exception as e:
        res.warn(f"Manifest 写回失败：{e}")
        return False
    res.add_patch(
        f"AndroidManifest.xml: LAUNCHER {lfull} -> {tfull}",
        "启动页绕过：移除授权页 MAIN/LAUNCHER intent-filter，转给主界面 Activity，并设 exported=true",
    )
    res.add_finding("launcher", tfull, "新的 LAUNCHER Activity", "info")
    return True


# ------------------------------------------------------------------ 签名

def _ensure_keystore(res: CrackResult, out_dir: Path = None) -> Optional[Path]:
    keytool = find_tool("keytool")
    # 优先复用已有 keystore；否则生成到确实可写的目录
    for cand in (app_dir() / "kmcrack.keystore", (out_dir / "kmcrack.keystore") if out_dir else None):
        try:
            if cand is not None and cand.exists():
                return cand
        except Exception:
            pass
    if not keytool:
        res.warn("未找到 keytool，无法自动生成签名证书")
        return None
    writable = None
    try:
        from .common import writable_dir
        writable = writable_dir()
    except Exception:
        pass
    ks = (writable / "kmcrack.keystore") if writable is not None else (app_dir() / "kmcrack.keystore")
    rc, out, err = run([
        keytool, "-genkeypair", "-v", "-keystore", str(ks), "-alias", "kmcrack",
        "-keyalg", "RSA", "-keysize", "2048", "-validity", "10000",
        "-storepass", "kmcrack123", "-keypass", "kmcrack123",
        "-dname", "CN=KMCrack,O=KMCrack,C=CN",
    ], timeout=120, log=res.log)
    if rc == 0 and ks.exists():
        return ks
    res.warn(f"生成 keystore 失败：{(err or out)[-300:]}")
    return None


# ------------------------------------------------------------------ Frida

def _write_frida_script(path: Path, pkg: str, candidates: list):
    lines = [
        "// KMCrack 自动生成：Frida 动态 Hook 脚本（不改包，直接把验证方法改为返回 true）",
        "// 用法: frida -U -f " + (pkg or "<包名>") + " -l " + path.name + " --no-pause",
        "Java.perform(function () {",
        "    function hookRet(cls, method, ret) {",
        "        try {",
        "            var C = Java.use(cls);",
        "            C[method].overloads.forEach(function (ov) {",
        "                ov.implementation = function () {",
        "                    console.log('[KMCrack] ' + cls + '.' + method + ' -> ' + ret);",
        "                    if (ret === 'Z') return true;",
        "                    if (ret === 'I') return 1;",
        "                    return ov.apply(this, arguments);",
        "                };",
        "            });",
        "            console.log('[KMCrack] hooked ' + cls + '.' + method);",
        "        } catch (e) {",
        "            console.log('[KMCrack] skip ' + cls + '.' + method + ': ' + e);",
        "        }",
        "    }",
    ]
    seen = set()
    for c in candidates:
        key = (c["cls"], c["name"], c["ret"])
        if key in seen or not c["cls"]:
            continue
        seen.add(key)
        lines.append(f"    hookRet({c['cls']!r}.replace(/\\//g, '.'), {c['name']!r}, {c['ret']!r});")
    lines.append("});")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


# ------------------------------------------------------------------ 主流程

def analyze_and_patch(target: str, out_dir: str, auto: bool = True, log=None):
    res = CrackResult(target=target, kind="apk")
    def rlog(m):
        res.log(m)
        if log:
            log(m)

    target_path = Path(target).resolve()
    out_dir_path = Path(out_dir).resolve()
    out_dir_path.mkdir(parents=True, exist_ok=True)
    res.output_dir = str(out_dir_path)
    stem = safe_stem(str(target_path))
    work = out_dir_path / (stem + "_work")

    apktool = find_tool("apktool")
    if not apktool:
        res.warn("未找到 apktool（设置环境变量 KMCRACK_APKTOOL 或放到 tools/apktool.bat）")
        return res, None

    # 清理旧工作目录
    if work.exists():
        shutil.rmtree(work, ignore_errors=True)
    rlog(f"[*] 解包 APK -> {work}")
    rc, out, err = run([apktool, "d", "-f", "-o", str(work), str(target_path)],
                       timeout=900, log=rlog)
    if rc != 0 or not (work / "AndroidManifest.xml").exists():
        res.warn(f"apktool 解包失败：{(err or out)[-500:]}")
        return res, None

    # 1) smali 分析 + patch
    candidates = _process_smali(work, res, auto)

    # 2) 启动页绕过
    manifest = work / "AndroidManifest.xml"
    try:
        _, _, pkg, _, _ = _launcher_and_activities(manifest)
    except Exception:
        pkg = ""
    _bypass_launcher(manifest, res, auto)

    # 3) Frida 脚本（始终生成）
    frida_path = out_dir_path / (stem + "_frida.js")
    try:
        _write_frida_script(frida_path, pkg, candidates)
        res.log(f"[*] 已生成 Frida 脚本：{frida_path}")
    except Exception as e:
        res.warn(f"Frida 脚本生成失败：{e}")

    if not auto:
        res.method = "仅分析（未应用补丁）"
        res.verify = "未执行"
        return res, None

    # 4) 回编
    raw_apk = out_dir_path / (stem + "_raw.apk")
    rlog("[*] apktool 回编 ...")
    rc, out, err = run([apktool, "b", str(work), "-o", str(raw_apk)], timeout=900, log=rlog)
    if rc != 0 or not raw_apk.exists():
        res.warn(f"apktool 回编失败：{(err or out)[-500:]}")
        return res, None

    # 5) zipalign
    zipalign = find_tool("zipalign")
    aligned = out_dir_path / (stem + "_aligned.apk")
    if zipalign:
        rc, out, err = run([zipalign, "-f", "-p", "4", str(raw_apk), str(aligned)], timeout=300, log=rlog)
        if rc != 0 or not aligned.exists():
            res.warn(f"zipalign 失败：{(err or out)[-300:]}")
            aligned = raw_apk
    else:
        res.warn("未找到 zipalign，跳过对齐")
        aligned = raw_apk

    # 6) apksigner 签名
    apksigner = find_tool("apksigner")
    signed = out_dir_path / (stem + "_cracked.apk")
    if not apksigner:
        res.warn("未找到 apksigner，未签名（Android 无法安装未签名 APK）")
        return res, None
    ks = _ensure_keystore(res, out_dir_path)
    if not ks:
        res.warn("无可用签名证书，未签名")
        return res, None
    rlog("[*] apksigner 签名 ...")
    rc, out, err = run([
        apksigner, "sign", "--ks", str(ks), "--ks-key-alias", "kmcrack",
        "--ks-pass", "pass:kmcrack123", "--key-pass", "pass:kmcrack123",
        "--out", str(signed), str(aligned),
    ], timeout=600, log=rlog)
    if rc != 0 or not signed.exists():
        res.warn(f"apksigner 签名失败：{(err or out)[-500:]}")
        return res, None

    res.output = str(signed)
    res.output_dir = str(out_dir_path)
    res.ok = True
    res.method = "smali 验证方法 patch（返回 true）+ 启动页绕过（如适用）+ 重打包重签名"
    res.verify = "已用 apksigner verify 校验签名（见日志）；真机运行未验证（无连接设备）"
    # 签名校验
    rc, out, err = run([apksigner, "verify", "--verbose", str(signed)], timeout=120, log=rlog)
    if rc == 0:
        res.log("[+] apksigner verify 通过")
    else:
        res.warn(f"apksigner verify 返回 {rc}：{(err or out)[-300:]}")
    rlog(f"[+] 已生成破解 APK：{signed}")
    return res, signed
