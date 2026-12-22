# -*- coding: utf-8 -*-
"""破解报告生成（Markdown）。"""
from __future__ import annotations

from pathlib import Path

from .common import CrackResult


def write_report(res: CrackResult, report_path: Path) -> Path:
    L = []
    L.append("# KMCrack 卡密破解报告")
    L.append("")
    L.append(f"- **目标文件**：`{res.target}`")
    L.append(f"- **识别类型**：{res.kind}")
    L.append(f"- **结果**：{'成功（已产出破解文件）' if res.ok else '未产出破解文件'}")
    L.append(f"- **采用手段**：{res.method or '未执行'}")
    if res.output:
        L.append(f"- **输出**：`{res.output}`")
    L.append(f"- **验证情况**：{res.verify or '未验证'}")
    L.append("")

    L.append("## 补丁记录")
    if res.patches:
        L.append("| 位置 | 说明 | 状态 |")
        L.append("|---|---|---|")
        for p in res.patches:
            L.append(f"| `{p.where}` | {p.detail.replace('|', '/')} | {'已应用' if p.applied else '未应用'} |")
    else:
        L.append("（无）")
    L.append("")

    groups = {}
    for f in res.findings:
        groups.setdefault(f.kind, []).append(f)
    if groups:
        L.append("## 线索与定位")
        for kind, items in groups.items():
            L.append(f"### {kind}（{len(items)}）")
            for f in items[:60]:
                L.append(f"- `{f.where}` [{f.confidence}] {f.detail}")
            if len(items) > 60:
                L.append(f"- ……其余 {len(items) - 60} 条略")
            L.append("")

    if res.warnings:
        L.append("## 警告 / 限制")
        for w in res.warnings:
            L.append(f"- {w}")
        L.append("")

    L.append("## 执行日志（尾部）")
    L.append("```")
    L.extend(res.logs[-80:])
    L.append("```")
    L.append("")

    L.append("## 未验证项 / 使用提示")
    L.append("- 本工具只做静态分析与补丁，运行时是否生效需自行运行破解后的文件确认。")
    L.append("- APK 未能连接真机/模拟器时，安装与运行结果未验证；请先备份原文件。")
    L.append("- 联网卡密验证 / 加固壳 / VM 保护 / 服务端签发类授权，静态 patch 不一定生效；")
    L.append("  可结合工具生成的 Frida 脚本（`*_frida.js`）做动态 Hook。")
    L.append("")

    report_path.write_text("\n".join(L), encoding="utf-8")
    return report_path
