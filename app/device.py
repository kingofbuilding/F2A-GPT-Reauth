"""设备标识（oai-did）持久化。

OpenAI 把 `oai-did` 当作设备指纹的一部分：同一个 did 反复登录 = 认识这台设备；
每次换新 did = 每次都是陌生设备，更容易被要求邮箱验证码。

模式（REAUTH_DEVICE_MODE）：

  per-account  每个邮箱固定一个 did（默认，最像真人长期使用同一台机器）
  global       所有账号共用一个 did（最省，但多账号会互相"污染"设备历史）
  random       每次随机（旧行为，最容易触发验证）
"""

from __future__ import annotations

import json
import os
import pathlib
import threading
import uuid

_LOCK = threading.Lock()


def _store_path(data_dir: pathlib.Path) -> pathlib.Path:
    return data_dir / "devices.json"


def _load(path: pathlib.Path) -> dict[str, str]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return {str(k): str(v) for k, v in data.items() if isinstance(v, str)}
    except Exception:  # noqa: BLE001
        return {}


def _save(path: pathlib.Path, data: dict[str, str]) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError:
        pass


def get_device_id(data_dir: pathlib.Path, account_key: str = "", mode: str = "per-account") -> str:
    mode = (mode or "per-account").lower()
    if mode == "random":
        return str(uuid.uuid4())

    key = "global" if mode == "global" else (account_key.strip().lower() or "global")
    path = _store_path(data_dir)

    with _LOCK:
        data = _load(path)
        value = data.get(key)
        if value:
            return value
        value = str(uuid.uuid4())
        data[key] = value
        _save(path, data)
        return value


def forget(data_dir: pathlib.Path, account_key: str) -> bool:
    """需要"换设备"时清掉这个账号的 did。"""
    path = _store_path(data_dir)
    with _LOCK:
        data = _load(path)
        if account_key.lower() in data:
            data.pop(account_key.lower(), None)
            _save(path, data)
            return True
        return False


def mode_of() -> str:
    return (os.getenv("REAUTH_DEVICE_MODE", "per-account") or "per-account").strip().lower()
