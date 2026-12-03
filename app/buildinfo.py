"""构建标识与能力清单。

用途：出问题时先确认「你跑的是哪一版代码」，避免拿旧进程的报错判断新逻辑。
BUILD 由 app/ 下所有 .py 的大小 + mtime 派生，改代码即变。
"""

from __future__ import annotations

import hashlib
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent


def build_id() -> str:
    digest = hashlib.sha256()
    for path in sorted(ROOT.rglob("*.py")):
        try:
            stat = path.stat()
        except OSError:
            continue
        digest.update(f"{path.relative_to(ROOT)}:{stat.st_size}:{int(stat.st_mtime)}".encode())
    return digest.hexdigest()[:10]


FEATURES: tuple[str, ...] = (
    "pwd_switch",  # 验证页 → 切回密码登录
    "per_step_sentinel",  # 密码步独立 sentinel
    "datadog_headers",
    "homepage_warm",
    "curl_cffi",  # 取决于是否安装
    "require_refresh_token",
    "attempts_trace",
    "imap_otp",
)


def features() -> list[str]:
    items = [name for name in FEATURES if name != "curl_cffi"]
    try:
        from .drivers.transport import backend_available

        if backend_available():
            items.append("curl_cffi")
    except Exception:  # noqa: BLE001
        pass
    return items
