"""离线驱动：不联网，直接用占位 JWT 走完整流水线。

用途：跑通/演示/回归测试，验证「解析 → 各格式文件 → 打包」这一段，
而不消耗任何真实账号与上游配额。生产使用请把 REAUTH_DRIVER 设为 protocol。
"""

from __future__ import annotations

import secrets
import time
import uuid

from ..config import Settings
from ..jwtutil import encode_unsigned, iso_from_epoch
from .base import Session, StepReporter


class MockDriver:
    name = "mock"

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    async def login(self, email: str, password: str, secret: str, report: StepReporter | None = None) -> Session:
        report = report or StepReporter()
        account_id = str(uuid.uuid4())
        user_id = f"user-{uuid.uuid4().hex[:24]}"
        now = int(time.time())
        exp = now + 3600 * 24 * 7

        await report("建立会话", "ok", "mock：跳过网络")
        await report("登录", "ok", f"mock：接受 {email}")
        await report("2FA", "ok", "mock：跳过 TOTP 校验")
        await report("换取 token", "ok", "mock：签发占位 JWT")

        auth_claim = {
            "chatgpt_account_id": account_id,
            "chatgpt_user_id": user_id,
            "chatgpt_plan_type": "plus",
            "email": email,
        }
        access = encode_unsigned(
            {
                "iss": "https://auth.openai.com",
                "aud": ["https://api.openai.com/v1"],
                "exp": exp,
                "iat": now,
                "sub": user_id,
                "email": email,
                "https://api.openai.com/auth": auth_claim,
                "https://api.openai.com/profile": {"email": email, "email_verified": True},
            }
        )
        id_token = encode_unsigned(
            {
                "iss": "https://auth.openai.com",
                "aud": ["app_EMoamEEZ73f0CkXaXp7hrann"],
                "exp": exp,
                "iat": now,
                "sub": user_id,
                "email": email,
                "https://api.openai.com/auth": auth_claim,
            }
        )
        await report("生成文件", "ok", "mock：会话就绪")

        return Session(
            access_token=access,
            refresh_token=f"v1|mock-{secrets.token_hex(24)}",
            id_token=id_token,
            session_token=secrets.token_urlsafe(48),
            email=email,
            account_id=account_id,
            user_id=user_id,
            plan_type="plus",
            expires_at=iso_from_epoch(exp),
            driver=self.name,
            warnings=["mock 驱动产物仅用于链路验证，不可导入真实面板"],
            raw={"mock": True},
        )
