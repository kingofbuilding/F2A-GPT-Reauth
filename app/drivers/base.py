"""驱动公共类型：Session 是唯一向下游交付的中间产物。"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

StepCallback = Callable[[str, str, str], Awaitable[None]]


class DriverError(RuntimeError):
    """带错误码的登录失败，前端直接展示 code + message。"""

    def __init__(self, code: str, message: str, *, detail: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.detail = detail

    def to_public(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message, "detail": self.detail[:800]}


@dataclass
class Session:
    access_token: str = ""
    refresh_token: str = ""
    id_token: str = ""
    session_token: str = ""
    email: str = ""
    account_id: str = ""
    user_id: str = ""
    plan_type: str = ""
    expires_at: str = ""
    driver: str = ""
    warnings: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)

    def to_public(self) -> dict[str, Any]:
        return {
            "email": self.email,
            "account_id": self.account_id,
            "plan_type": self.plan_type,
            "expires_at": self.expires_at,
            "has_refresh_token": bool(self.refresh_token),
            "has_session_token": bool(self.session_token),
            "driver": self.driver,
            "warnings": self.warnings,
        }


class StepReporter:
    """把驱动内部的进度写回任务对象；失败不抛，避免打断登录。"""

    def __init__(self, emit: StepCallback | None = None) -> None:
        self._emit = emit
        self.log: list[tuple[float, str, str, str]] = []

    async def __call__(self, name: str, status: str, detail: str = "") -> None:
        self.log.append((time.time(), name, status, detail))
        if self._emit is None:
            return
        try:
            await self._emit(name, status, detail)
        except Exception:  # noqa: BLE001
            pass
