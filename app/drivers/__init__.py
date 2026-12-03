"""驱动工厂：按 REAUTH_DRIVER 选择实现，全部实现同一个 login 签名。"""

from __future__ import annotations

from typing import Protocol

from ..config import Settings
from .base import DriverError, Session, StepReporter
from .mock import MockDriver
from .openai_protocol import ProtocolDriver

__all__ = ["DriverError", "Session", "StepReporter", "LoginDriver", "get_driver"]


class LoginDriver(Protocol):
    name: str

    async def login(self, email: str, password: str, secret: str, report: StepReporter | None = None) -> Session: ...


def get_driver(settings: Settings, name_override: str = "") -> LoginDriver:
    name = (name_override or settings.driver or "protocol").lower()
    if name == "mock":
        return MockDriver(settings)
    if name == "browser":
        from .openai_browser import BrowserDriver

        return BrowserDriver(settings)
    if name == "cdp":
        from .openai_cdp import CdpDriver

        return CdpDriver(settings)
    if name == "protocol":
        return ProtocolDriver(settings)
    raise DriverError("unknown_driver", f"未知驱动：{name}（可选 protocol / cdp / browser / mock）")
