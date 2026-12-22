# -*- coding: utf-8 -*-
"""PyInstaller 打包 EXE 的 CArchive 解包（只解包提取，不自动重打包）。

PyInstaller 的 CArchive 结构：
  cookie: '!8sIIII64s' = magic(8) + archive_length(4) + toc_offset(4) + toc_length(4)
                          + pyvers(4) + pylib_name(64)，共 88 字节
  TOC entry: '!IIIIBc' = entry_length, offset, length, uncompressed_length,
              compression_flag, typecode，后跟 pad 到 16 字节的 name
"""
from __future__ import annotations

import struct
import zlib
from pathlib import Path

from .common import CrackResult, safe_stem


MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
COOKIE_FMT = "!8sIIII64s"
COOKIE_LEN = struct.calcsize(COOKIE_FMT)
TOC_FMT = "!IIIIBc"
TOC_LEN = struct.calcsize(TOC_FMT)

SCAN_KEYWORDS = ["卡密", "激活", "授权", "license", "serial", "expired", "trial", "registered", "vip"]


def _safe_rel(name: str) -> str:
    name = name.replace("\\", "/")
    parts = []
    for p in name.split("/"):
        if p in ("", ".", ".."):
            continue
        parts.append(p)
    return "/".join(parts) or "unnamed.bin"


def analyze_and_patch(target: str, out_dir: str, auto: bool = True, log=None):
    res = CrackResult(target=target, kind="pyinstaller")
    def rlog(m):
        res.log(m)
        if log:
            log(m)

    target_path = Path(target).resolve()
    out_dir_path = Path(out_dir).resolve()
    out_dir_path.mkdir(parents=True, exist_ok=True)
    res.output_dir = str(out_dir_path)
    stem = safe_stem(str(target_path))

    try:
        data = target_path.read_bytes()
    except Exception as e:
        res.warn(f"读取失败：{e}")
        return res, None
    idx = data.rfind(MAGIC)
    if idx < 0:
        res.warn("未找到 PyInstaller cookie")
        return res, None
    try:
        magic, archive_len, toc_offset, toc_len, pyvers, pylib = struct.unpack_from(COOKIE_FMT, data, idx)
    except Exception as e:
        res.warn(f"解析 cookie 失败：{e}")
        return res, None
    end = idx + COOKIE_LEN
    start = end - archive_len
    if start < 0 or toc_offset + toc_len > archive_len:
        res.warn("CArchive 范围无效（可能被修改/截断）")
        return res, None

    toc_data = data[start + toc_offset: start + toc_offset + toc_len]
    entries = []
    cur = 0
    while cur + TOC_LEN <= len(toc_data):
        try:
            entry_len, offset, length, ulen, comp, typecode = struct.unpack_from(TOC_FMT, toc_data, cur)
        except Exception:
            break
        if entry_len < TOC_LEN or cur + entry_len > len(toc_data):
            break
        name_raw = toc_data[cur + TOC_LEN: cur + entry_len]
        name = name_raw.rstrip(b"\x00").decode("utf-8", "replace")
        tc = typecode.decode("ascii", "replace")
        entries.append({"name": name, "offset": offset, "length": length, "ulen": ulen,
                        "comp": comp, "type": tc})
        cur += entry_len

    rlog(f"[*] PyInstaller 归档：python={pyvers}, 条目 {len(entries)} 个, 归档长度 {archive_len}")

    out_root = out_dir_path / (stem + "_pyi")
    out_root.mkdir(parents=True, exist_ok=True)
    n_ok = 0
    n_fail = 0
    hit_files = []
    for e in entries:
        if e["type"] == "o":  # option
            continue
        raw = data[start + e["offset"]: start + e["offset"] + e["length"]]
        try:
            if e["comp"]:
                blob = zlib.decompress(raw)
            else:
                blob = raw
        except Exception:
            n_fail += 1
            blob = raw
        rel = _safe_rel(e["name"])
        dest = out_root / rel
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(blob)
            n_ok += 1
        except Exception:
            n_fail += 1
            continue
        # 在提取出的脚本/模块中找关键词线索
        if e["type"] in ("s", "m", "M", "z") or dest.suffix in (".pyc", ".pyd", ".dll"):
            low = blob.lower()
            hits = [k for k in SCAN_KEYWORDS
                    if (k.encode("utf-8") in blob) or (k.lower().encode("utf-8") in low)
                    or (k.encode("utf-16le") in blob)]
            if hits:
                hit_files.append((rel, hits))

    res.output = str(out_root)
    res.ok = n_ok > 0
    res.method = "PyInstaller CArchive 解包提取（未自动反编译/重打包）"
    res.verify = f"已提取 {n_ok} 个成员到 {out_root}（失败 {n_fail}）；运行验证未执行"
    res.add_finding("pyi", str(out_root), f"解包出 {n_ok} 个文件", "high")
    for rel, hits in hit_files[:20]:
        res.add_finding("string", rel, f"提取脚本含关键词：{hits}", "medium")
    if not auto:
        res.method = "仅定位 PyInstaller 归档（未提取）"
    rlog(f"[+] 已提取 {n_ok} 个文件 -> {out_root}")
    if hit_files:
        rlog(f"[*] 提取物中含卡密关键词的文件 {len(hit_files)} 个（见报告）")
    return res, res.output
