# -*- coding: utf-8 -*-
"""输入文件类型识别。"""
from __future__ import annotations

import zipfile
from pathlib import Path

import pefile


PYINSTALLER_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"


def _is_apk(path: Path) -> bool:
    try:
        if not zipfile.is_zipfile(path):
            return False
        with zipfile.ZipFile(path) as zf:
            names = set(zf.namelist())
        return "AndroidManifest.xml" in names and any(
            n == "classes.dex" or (n.startswith("classes") and n.endswith(".dex"))
            or n.startswith("assets/") for n in names
        ) and "AndroidManifest.xml" in names
    except Exception:
        return False


def _pe_info(path: Path):
    try:
        pe = pefile.PE(str(path), fast_load=True)
        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            ]
        )
        return pe
    except Exception:
        return None


def _tail_contains(path: Path, magic: bytes, tail_size: int = 262144) -> bool:
    try:
        size = path.stat().st_size
        with open(path, "rb") as f:
            f.seek(max(0, size - tail_size))
            return magic in f.read(tail_size)
    except Exception:
        return False


def detect(path_str: str) -> dict:
    """返回 {kind, detail, pe}。kind ∈ apk / dotnet / dotnet-apphost / native / native-upx / pyinstaller / unknown"""
    path = Path(path_str)
    info = {"kind": "unknown", "detail": "", "pe": None}

    if not path.is_file():
        info["detail"] = "文件不存在"
        return info

    with open(path, "rb") as f:
        head = f.read(16)

    if head[:2] == b"PK":
        if _is_apk(path):
            info["kind"] = "apk"
            info["detail"] = "Android APK（ZIP 容器含 AndroidManifest.xml 与 classes*.dex）"
        else:
            info["kind"] = "unknown"
            info["detail"] = "ZIP 容器，但不是 Android APK"
        return info

    if head[:2] != b"MZ":
        info["kind"] = "unknown"
        info["detail"] = "不是 PE 也不是 APK"
        return info

    pe = _pe_info(path)
    info["pe"] = pe
    if pe is None:
        info["detail"] = "PE 解析失败"
        return info

    # .NET 程序集：COM Descriptor 目录 RVA 非 0
    try:
        com = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
        is_dotnet = com.VirtualAddress != 0 and com.Size != 0
    except Exception:
        is_dotnet = False

    if is_dotnet:
        info["kind"] = "dotnet"
        info["detail"] = ".NET 程序集（含 CLI 元数据）"
        return info

    # PyInstaller
    if _tail_contains(path, PYINSTALLER_MAGIC):
        info["kind"] = "pyinstaller"
        info["detail"] = "PyInstaller 打包的 EXE（检测到 MEI cookie）"
        return info

    # UPX
    upx = False
    try:
        for sec in pe.sections:
            name = (sec.Name or b"").rstrip(b"\x00").decode("ascii", "ignore")
            if name.upper().startswith("UPX"):
                upx = True
                break
    except Exception:
        pass
    if upx:
        info["kind"] = "native-upx"
        info["detail"] = "UPX 加壳的原生 PE"
        return info

    # .NET Core apphost：原生 exe 旁边有同名 .dll 且是 .NET
    dll = path.with_suffix(".dll")
    if dll.exists():
        try:
            dpe = pefile.PE(str(dll), fast_load=True)
            dpe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]]
            )
            com = dpe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
            if com.VirtualAddress != 0 and com.Size != 0:
                info["kind"] = "dotnet-apphost"
                info["detail"] = f".NET Core apphost，逻辑在同目录 {dll.name}"
                return info
        except Exception:
            pass

    info["kind"] = "native"
    info["detail"] = "原生 PE（x86/x64）"
    return info
