"""浏览器驱动（可选）：真浏览器填表，天然过 sentinel / Cloudflare / Arkose。

需要 `pip install playwright && playwright install chromium`。
协议端点的字段一变，纯 HTTP 驱动就会挂；浏览器驱动只看页面结构，坏得慢。

同样只做两件事：走完登录拿会话，再用自己的 PKCE 静默换 code。
"""

from __future__ import annotations

import asyncio
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx

from ..config import Settings
from ..jwtutil import decode_payload, extract_claims, iso_from_epoch
from ..pkce import REDIRECT_URI, Pkce
from ..totp import totp, totp_candidates
from .base import DriverError, Session, StepReporter
from .openai_protocol import CLIENT_ID, BASE_HEADERS, ProtocolDriver, build_authorize_url

EMAIL_SELECTORS = [
    "input#email-input",
    "input[name='email']",
    "input[type='email']",
    "input[autocomplete='username']",
]
PASSWORD_SELECTORS = [
    "input#password",
    "input[name='password']",
    "input[type='password']",
]
CODE_SELECTORS = [
    "input#code",
    "input[name='code']",
    "input[autocomplete='one-time-code']",
    "input[inputmode='numeric']",
]
SUBMIT_TEXTS = ["Continue", "Log in", "Next", "继续", "登录", "Verify", "验证"]


class BrowserDriver:
    name = "browser"
    max_concurrency = 1

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    async def login(self, email: str, password: str, secret: str, report: StepReporter | None = None) -> Session:
        report = report or StepReporter()
        try:
            from playwright.async_api import async_playwright  # noqa: PLC0415
        except ImportError as exc:  # pragma: no cover - 取决于环境
            raise DriverError(
                "driver_unavailable",
                "browser 驱动需要 playwright：pip install playwright && playwright install chromium",
                detail=str(exc),
            ) from exc

        pkce = Pkce.create()
        captured: dict[str, str] = {}

        async with async_playwright() as pw:
            launch_kwargs: dict[str, Any] = {"headless": self.settings.headless}
            if self.settings.proxy_url:
                launch_kwargs["proxy"] = {"server": self.settings.proxy_url}
            browser = await pw.chromium.launch(**launch_kwargs)
            context = await browser.new_context(
                user_agent=BASE_HEADERS["user-agent"],
                locale="en-US",
                viewport={"width": 1280, "height": 860},
            )
            page = await context.new_page()

            def on_request(request: Any) -> None:
                if request.url.startswith(REDIRECT_URI) and "code=" in request.url:
                    captured["code"] = parse_qs(urlparse(request.url).query).get("code", [""])[0]

            page.on("request", on_request)

            await report("建立会话", "run", "打开授权页")
            await page.goto(build_authorize_url(pkce), wait_until="domcontentloaded", timeout=90_000)
            await report("建立会话", "ok", page.url.split("?")[0])

            await report("登录", "run", "填写邮箱")
            await self._fill_first(page, EMAIL_SELECTORS, email)
            await self._submit(page)
            await page.wait_for_timeout(1200)

            await report("登录", "run", "填写密码")
            await self._fill_first(page, PASSWORD_SELECTORS, password)
            await self._submit(page)
            await page.wait_for_timeout(1500)

            if "add-phone" in page.url:
                await browser.close()
                raise DriverError("add_phone_required", "该账号要求绑定手机号，浏览器驱动也无法绕过")

            await report("2FA", "run", "填写动态码")
            code = totp(secret)
            await self._fill_first(page, CODE_SELECTORS, code)
            await self._submit(page)
            await report("2FA", "ok", f"动态码 {code} 已提交")

            await report("换取 token", "run", "等待回调")
            for _ in range(60):
                if captured.get("code"):
                    break
                await asyncio.sleep(0.5)

            web_session: dict[str, Any] = {}
            try:
                response = await context.request.get("https://chatgpt.com/api/auth/session")
                if response.ok:
                    web_session = await response.json()
            except Exception:  # noqa: BLE001
                web_session = {}

            if not captured.get("code"):
                await browser.close()
                raise DriverError("callback_missing", "未能捕获授权回调，登录未完成")

            await browser.close()

        tokens = await self._exchange(captured["code"], pkce.verifier, report)
        session = self._merge(web_session, tokens)
        if not session.access_token:
            raise DriverError("no_access_token", "登录成功但未取到 access_token")
        session.warnings.append("browser 驱动未单独申请 Codex 会话，refresh_token 可能缺失")
        return session

    # ------------------------------------------------------------------ #

    async def _fill_first(self, page: Any, selectors: list[str], value: str) -> None:
        last_error = ""
        for selector in selectors:
            try:
                locator = page.locator(selector).first
                await locator.wait_for(state="visible", timeout=8_000)
                await locator.fill(value)
                return
            except Exception as exc:  # noqa: BLE001
                last_error = str(exc)[:200]
                continue
        raise DriverError("selector_missing", f"页面上找不到输入框：{selectors[0]}", detail=last_error)

    async def _submit(self, page: Any) -> None:
        for selector in ["button[type='submit']", "button:has-text('Continue')", "button:has-text('Log in')", "button"]:
            try:
                locator = page.locator(selector).first
                await locator.wait_for(state="visible", timeout=4_000)
                await locator.click()
                return
            except Exception:  # noqa: BLE001
                continue
        try:
            await page.keyboard.press("Enter")
        except Exception as exc:  # noqa: BLE001
            raise DriverError("submit_failed", "无法提交表单", detail=str(exc)) from exc

    async def _exchange(self, code: str, verifier: str, report: StepReporter) -> dict[str, Any]:
        driver = ProtocolDriver(self.settings)
        async with httpx.AsyncClient(timeout=60.0, proxy=self.settings.proxy_url or None) as client:
            response = await client.post(
                "https://auth.openai.com/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": REDIRECT_URI,
                    "client_id": CLIENT_ID,
                    "code_verifier": verifier,
                },
                headers={"content-type": "application/x-www-form-urlencoded", "accept": "application/json"},
            )
        if response.status_code >= 400:
            raise DriverError("token_exchange_failed", f"HTTP {response.status_code}", detail=response.text[:400])
        data = response.json()
        await report("换取 token", "ok", "已换出 access/refresh/id token")
        _ = driver
        return data if isinstance(data, dict) else {}

    def _merge(self, web: dict[str, Any], tokens: dict[str, Any]) -> Session:
        access = str(tokens.get("access_token") or web.get("accessToken") or "")
        claims: dict[str, Any] = {}
        expires_at = ""
        if access:
            try:
                payload = decode_payload(access)
                claims = extract_claims(payload)
                expires_at = iso_from_epoch(payload.get("exp"))
            except ValueError:
                pass
        user = web.get("user") if isinstance(web.get("user"), dict) else {}
        return Session(
            access_token=access,
            refresh_token=str(tokens.get("refresh_token") or web.get("refreshToken") or ""),
            id_token=str(tokens.get("id_token") or web.get("idToken") or ""),
            session_token=str(web.get("sessionToken") or ""),
            email=str(user.get("email") or claims.get("email") or "").lower(),
            account_id=str(claims.get("account_id") or ""),
            user_id=str(claims.get("user_id") or ""),
            plan_type=str(claims.get("plan_type") or "").lower(),
            expires_at=expires_at,
            driver=self.name,
            raw={"web_session_keys": sorted(web.keys())},
        )
