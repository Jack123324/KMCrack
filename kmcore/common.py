# -*- coding: utf-8 -*-
"""公共工具：外部工具定位、子进程执行、结果结构。"""
from __future__ import annotations

import os
import sys
import shutil
import subprocess
from pathlib import Path
from dataclasses import dataclass, field
from typing import Optional


APP_NAME = "KMCrack"
APP_DIR = Path.home() / ".kmcrack"
try:
    APP_DIR.mkdir(parents=True, exist_ok=True)
except Exception:
    pass

_WRITABLE_DIR = None


def app_dir() -> Path:
    try:
        APP_DIR.mkdir(parents=True, exist_ok=True)
    except Exception:
        pass
    return APP_DIR


def writable_dir() -> Path:
    """返回一个“确实能创建文件”的可写目录（沙箱/受限环境下 ~/.kmcrack 可能不可写）。

    顺序：exe 同级 kmcrack_data > 当前目录 kmcrack_data > ~/.kmcrack > %TEMP%/KMCrack。
    """
    global _WRITABLE_DIR
    if _WRITABLE_DIR is not None:
        return _WRITABLE_DIR
    cands = [
        _exe_dir() / "kmcrack_data",
        Path.cwd() / "kmcrack_data",
        app_dir(),
        Path(os.environ.get("TEMP", str(Path.home()))) / "KMCrack",
    ]
    for c in cands:
        try:
            c.mkdir(parents=True, exist_ok=True)
            probe = c / ("write_test_%d.tmp" % os.getpid())
            probe.write_text("ok", encoding="utf-8")
            probe.unlink()
            _WRITABLE_DIR = c
            return c
        except Exception:
            continue
    _WRITABLE_DIR = Path.cwd()
    return _WRITABLE_DIR


# 本机已实测可用路径（作为候选），优先用 PATH 中的命令，其次这些路径。
CANDIDATES = {
    "apktool": [
        r"D:\nixiang\apktool_3.0.3\apktool.bat",
        r"D:\nixiang\apktool_3.0.3\apktool.jar",
    ],
    "jadx": [
        r"C:\Users\Lenovo\.han\tools\jadx\bin\jadx.bat",
        r"C:\Users\Lenovo\.han\tools\jadx\bin\jadx",
    ],
    "zipalign": [
        r"D:\nixiang\Android\build-tools\36.0.0\zipalign.exe",
        r"D:\nixiang\Android\build-tools\36.0.0\zipalign",
    ],
    "apksigner": [
        r"D:\nixiang\Android\build-tools\36.0.0\apksigner.bat",
    ],
    "keytool": [
        r"D:\jdk-25.0.5.10002-hotspot\bin\keytool.exe",
    ],
    "java": [
        r"D:\jdk-25.0.5.10002-hotspot\bin\java.exe",
    ],
    "upx": [
        r"C:\Users\Lenovo\.han\tools\upx\upx-4.2.4-win64\upx.exe",
    ],
    "7z": [
        r"C:\Users\Lenovo\.han\tools\7zip\7z.exe",
    ],
}


def _exe_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def find_tool(name: str) -> Optional[str]:
    """查找外部工具。顺序：环境变量 KMCrack_<名字大写> > 同级 tools 目录 > PATH > 已知候选。"""
    env = os.environ.get("KMCRACK_" + name.upper())
    if env and Path(env).exists():
        return env

    # exe 同级 tools 目录（可随工具一起分发）
    local = _exe_dir() / "tools" / name
    for cand in (local, local.with_suffix(".exe"), local.with_suffix(".bat")):
        if cand.exists():
            return str(cand)

    found = shutil.which(name)
    if found:
        return found
    for cand in CANDIDATES.get(name, []):
        if Path(cand).exists():
            return cand
    return None


def run(cmd, timeout=600, cwd=None, log=None):
    """执行外部命令，返回 (returncode, stdout, stderr)。异常不抛出，返回 rc=-1。"""
    if log is not None:
        log(f"$ {' '.join(str(c) for c in cmd)}")
    # 本机默认 TEMP 目录会导致 Java File.createTempFile 拒绝访问（apktool 回编失败），
    # 统一把子进程（java/apktool/apksigner 等）的临时目录指到 ~/.kmcrack/tmp
    env = None
    try:
        tmp_dir = writable_dir() / "tmp"
        tmp_dir.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        env["TEMP"] = str(tmp_dir)
        env["TMP"] = str(tmp_dir)
        # 强制 JVM 的 java.io.tmpdir，避免 frozen 环境下继承到不可写的临时目录
        env["JAVA_TOOL_OPTIONS"] = "-Djava.io.tmpdir=" + str(tmp_dir)
    except Exception:
        env = None
    try:
        p = subprocess.run(
            [str(c) for c in cmd],
            capture_output=True,
            stdin=subprocess.DEVNULL,
            timeout=timeout,
            cwd=str(cwd) if cwd else None,
            env=env,
        )
        out = (p.stdout or b"").decode("utf-8", errors="replace")
        err = (p.stderr or b"").decode("utf-8", errors="replace")
        if log is not None and p.returncode != 0:
            tail = (err or out)[-1500:]
            log(f"  -> rc={p.returncode}: {tail}")
        return p.returncode, out, err
    except subprocess.TimeoutExpired:
        if log is not None:
            log(f"  -> 超时({timeout}s): {' '.join(str(c) for c in cmd)}")
        return -1, "", "timeout"
    except Exception as e:  # noqa
        if log is not None:
            log(f"  -> 异常: {e}")
        return -1, "", str(e)


# ---------------------------------------------------------------- 结果模型

@dataclass
class Finding:
    kind: str           # 线索类别：string / method / url / warning
    where: str          # 位置（类#方法 / 文件偏移）
    detail: str         # 描述
    confidence: str = "info"   # high / medium / low / info


@dataclass
class Patch:
    where: str
    detail: str
    applied: bool = True


@dataclass
class CrackResult:
    target: str
    kind: str = "unknown"
    ok: bool = False
    output: Optional[str] = None
    output_dir: Optional[str] = None
    findings: list = field(default_factory=list)
    patches: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    logs: list = field(default_factory=list)
    method: str = ""          # 采用的手段说明
    verify: str = ""          # 验证情况

    def log(self, msg: str):
        self.logs.append(msg)
        try:
            print(msg, flush=True)
        except Exception:
            pass

    def add_finding(self, kind, where, detail, confidence="info"):
        self.findings.append(Finding(kind, where, detail, confidence))

    def add_patch(self, where, detail, applied=True):
        self.patches.append(Patch(where, detail, applied))

    def warn(self, msg: str):
        self.warnings.append(msg)


def human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f}{unit}"
        n /= 1024.0
    return f"{n:.1f}TB"


def safe_stem(path: str) -> str:
    p = Path(path)
    return "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in p.stem)
