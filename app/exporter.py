"""落盘与打包：单账号单文件，多账号额外给一个 zip。"""

from __future__ import annotations

import json
import pathlib
import zipfile
from typing import Any, Iterable

from .session_formats import safe_filename


def write_json(path: pathlib.Path, payload: Any) -> pathlib.Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False)
    path.write_text(text + "\n", encoding="utf-8")
    return path


def json_bytes(payload: Any) -> bytes:
    return (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def unique_path(directory: pathlib.Path, name: str) -> pathlib.Path:
    """同名文件已存在时加序号，绝不静默覆盖别的账号的产物。"""
    path = directory / name
    if not path.exists():
        return path
    stem, dot, suffix = name.rpartition(".")
    if not dot:
        stem, suffix = name, ""
    index = 2
    while True:
        candidate = directory / (f"{stem}-{index}.{suffix}" if suffix else f"{stem}-{index}")
        if not candidate.exists():
            return candidate
        index += 1


def account_filename(email: str, fmt: str) -> str:
    return f"{safe_filename(email)}.{fmt}.json"


def make_zip(zip_path: pathlib.Path, files: Iterable[pathlib.Path], base_dir: pathlib.Path) -> pathlib.Path:
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for file_path in files:
            if not file_path.exists():
                continue
            try:
                arcname = str(file_path.relative_to(base_dir))
            except ValueError:
                arcname = file_path.name
            archive.write(file_path, arcname=arcname)
    return zip_path


def human_size(size: int) -> str:
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f}{unit}" if unit == "B" else f"{value:.1f}{unit}"
        value /= 1024
    return f"{value:.1f}GB"
