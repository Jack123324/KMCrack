#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""KMCrack 卡密破解器 —— 路由与命令行入口。

支持：
  - APK：smali 验证方法 patch（返回 true）+ 启动页绕过 + 重签名 + Frida 脚本
  - .NET EXE/DLL：IL 方法体替换为 return true
  - 原生 PE：关键词字符串定位 + 分支极性推理补丁（UPX 自动脱壳）
  - PyInstaller EXE：CArchive 解包提取
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from kmcore.common import CrackResult, safe_stem
from kmcore.detect import detect
from kmcore import apk_crack, dotnet_crack, native_crack, pyinstaller_crack
from kmcore.report import write_report

APP_TITLE = "KMCrack 卡密破解器 v1.0"


def run_crack(target, out_dir=None, auto=True, aggressive=False, log=None):
    """对单个目标路由破解并输出报告。返回 (CrackResult, report_path)。"""
    target = str(Path(target).resolve())
    info = detect(target)
    kind = info["kind"]
    if out_dir is None:
        out_dir = str(Path(target).parent / "kmcrack_out")
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    def _log(m):
        if log:
            try:
                log(m)
            except Exception:
                pass

    if kind == "apk":
        res, _ = apk_crack.analyze_and_patch(target, str(out_path), auto=auto, log=_log)
    elif kind in ("dotnet", "dotnet-apphost"):
        res, _ = dotnet_crack.analyze_and_patch(target, str(out_path), auto=auto, log=_log)
        res.kind = kind
    elif kind in ("native", "native-upx"):
        res, _ = native_crack.analyze_and_patch(target, str(out_path), auto=auto,
                                                aggressive=aggressive, log=_log)
        res.kind = kind
    elif kind == "pyinstaller":
        res, _ = pyinstaller_crack.analyze_and_patch(target, str(out_path), auto=True, log=_log)
    else:
        res = CrackResult(target=target, kind=kind)
        res.output_dir = str(out_path)
        res.warn("不支持的文件类型：%s（%s）。支持：APK、.NET EXE/DLL、原生 PE EXE、UPX、PyInstaller。"
                 % (kind, info.get("detail", "")))
    if not res.kind:
        res.kind = kind

    report_path = out_path / (safe_stem(target) + "_report.md")
    try:
        write_report(res, report_path)
        res.log("[*] 报告已写入：%s" % report_path)
    except Exception as e:
        res.warn("报告写入失败：%s" % e)
    return res, report_path


def main(argv=None):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    ap = argparse.ArgumentParser(prog="KMCrack", description=APP_TITLE)
    ap.add_argument("target", nargs="?", help="APK / EXE / DLL 文件路径")
    ap.add_argument("--out", "-o", default=None, help="输出目录（默认：目标同目录 kmcrack_out）")
    ap.add_argument("--no-auto", action="store_true", help="仅分析定位，不应用补丁")
    ap.add_argument("--aggressive-native", action="store_true",
                    help="原生 PE 自动打分支补丁（默认关闭；.NET/APK 的自动补丁默认开启）")
    args = ap.parse_args(argv)

    if not args.target:
        print(APP_TITLE)
        print("用法：KMCrack 目标文件 [--out 输出目录] [--no-auto] [--aggressive-native]")
        print("支持：APK / .NET EXE、DLL / 原生 PE EXE（含 UPX）/ PyInstaller EXE")
        return 2

    res, report = run_crack(args.target, args.out, auto=not args.no_auto,
                            aggressive=args.aggressive_native)
    try:
        print()
        print("=" * 64)
        print("结果 :", "成功，已产出破解文件" if res.ok else "未产出破解文件（详见报告）")
        print("类型 :", res.kind)
        print("手段 :", res.method or "未执行")
        print("输出 :", res.output or "-")
        print("报告 :", report)
        print("=" * 64)
    except Exception:
        pass
    return 0 if res.ok else 1


if __name__ == "__main__":
    sys.exit(main())
