"""CDP 驱动：附着到本机真实 Chrome，用浏览器完成登录，自动填密码与 2FA。

与 protocol 驱动的分工：

  protocol  纯 HTTP，快、无浏览器依赖；但账号被判风控时会卡在验证页
  cdp       真浏览器 + 真 profile + 真 cookie，密码/2FA 由脚本自动填；
            只多一个前提：本机有一个开着 --remote-debugging-port 的 Chrome

为什么不是普通 Playwright：新开浏览器实例（尤其 headless）实测会被
Cloudflare 拦成 "Just a moment..."；附着已有实例则直接进 /log-in。
"""

from __future__ import annotations

import asyncio
import contextlib
import pathlib
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx

from ..browser_flow import drive
from ..browser_launcher import chrome_process_count, default_profile, ensure_chrome
from ..browser_pool import forget, get_page, get_pool
from ..config import Settings
from ..jwtutil import decode_payload, extract_claims, iso_from_epoch
from ..mailbox import ImapCodeFetcher, MailConfig
from ..pkce import REDIRECT_URI, Pkce
from .base import DriverError, Session, StepReporter
from .openai_protocol import AUTH_HOST, CLIENT_ID, build_authorize_url


class CdpDriver:
    name = "cdp"
    # 每个账号独占一个 Chrome 实例（独立 profile/端口）；池子多大就能并行几个
    max_concurrency = 1

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._pool = get_pool(settings)
        self.max_concurrency = self._pool.size

    def _mail(self) -> ImapCodeFetcher | None:
        if not (self.settings.imap_host and self.settings.imap_user and self.settings.imap_password):
            return None
        return ImapCodeFetcher(
            MailConfig(
                host=self.settings.imap_host,
                port=self.settings.imap_port,
                user=self.settings.imap_user,
                password=self.settings.imap_password,
            )
        )

    async def login(self, email: str, password: str, secret: str, report: StepReporter | None = None) -> Session:
        report = report or StepReporter()
        try:
            from playwright.async_api import async_playwright  # noqa: PLC0415
        except ImportError as exc:
            raise DriverError(
                "driver_unavailable",
                "cdp 驱动需要 playwright：pip install playwright（无需下载浏览器）",
                detail=str(exc),
            ) from exc

        wait = int(getattr(self.settings, "browser_wait", 240) or 240)
        slot = await self._pool.acquire()
        cdp = slot.cdp
        profile = slot.profile
        pkce = Pkce.create()
        captured: dict[str, str] = {}

        t_begin = time.monotonic()
        await report("建立会话", "run", f"检查 / 拉起浏览器 {cdp}")
        if profile == default_profile() and chrome_process_count() > 0:
            await report("建立会话", "warn", "检测到 Chrome 正在运行，改用专用 profile")
            profile = str(self.settings.data_dir / "chrome-profile")

        ok, how = await asyncio.to_thread(ensure_chrome, cdp, profile, proxy=self.settings.proxy_url or "")
        if not ok and profile == default_profile():
            # 你自己的 Chrome 正在运行 → 换专用 profile 兜底，别让任务直接失败
            fallback = str(self.settings.data_dir / "chrome-profile")
            await report("建立会话", "warn", f"你的 Chrome 占用了 profile，改用专用目录 {pathlib.Path(fallback).name}")
            ok, how = await asyncio.to_thread(ensure_chrome, cdp, fallback, proxy=self.settings.proxy_url or "")
            if ok:
                profile = fallback
        if not ok:
            raise DriverError("cdp_unavailable", f"浏览器不可用：{how}", detail=f"cdp={cdp} profile={profile}")
        launch_s = time.monotonic() - t_begin

        # 常驻连接：跨任务复用浏览器与标签页，避免每次重新握手
        try:
            context, page = await get_page(cdp)
        except Exception as exc:  # noqa: BLE001
            await report("建立会话", "warn", f"连接失败，重连一次：{type(exc).__name__}")
            forget(cdp)
            await asyncio.to_thread(ensure_chrome, cdp, profile, proxy=self.settings.proxy_url or "")
            try:
                context, page = await get_page(cdp)
            except Exception as exc2:  # noqa: BLE001
                raise DriverError(
                    "cdp_unavailable",
                    f"浏览器连接失败：{exc2}",
                    detail=f"cdp={cdp} profile={profile}",
                ) from exc2

        connect_s = time.monotonic() - t_begin - launch_s
        await report(
            "建立会话",
            "ok",
            f"CDP 已附着 {cdp}（{how}；拉起 {launch_s:.1f}s + 连接 {connect_s:.1f}s）",
        )

        def on_request(request: Any) -> None:
            if request.url.startswith(REDIRECT_URI) and "code=" in request.url:
                query = parse_qs(urlparse(request.url).query)
                captured["code"] = query.get("code", [""])[0]
                captured["state"] = query.get("state", [""])[0]

        # 回调可能发生在任何一个标签页（同意页可能新开 tab），监听整个 context
        context.on("request", on_request)
        page.on("request", on_request)

        # 上一个账号的登录态会留在 profile 里，但这里不再发网络探测：
        # context.request 走 Playwright 自己的网络栈（不继承 Chrome 的代理），
        # 打 chatgpt.com 必然卡满超时（实测 4s 白等）。
        # 串号风险改由两处兜住：① 进授权页前 URL 若是已登录首页则清 cookie；
        # ② 换到 token 后校验邮箱（wrong_account 直接丢弃）。
        try:
            if "chatgpt.com" in page.url and "/auth/" not in page.url:
                await report("建立会话", "run", "页面停在已登录首页，清理会话后重登")
                await context.clear_cookies()
        except Exception:  # noqa: BLE001
            pass

        if "auth.openai.com" not in page.url:
            await report("登录", "run", "打开授权页")
            goto_started = time.monotonic()
            try:
                # commit：拿到响应就返回，剩余 DOM/JS 由后续轮询兜住，比 domcontentloaded 快数秒
                await page.goto(build_authorize_url(pkce), wait_until="commit", timeout=45_000)
            except Exception as exc:  # noqa: BLE001
                if not captured.get("code"):
                    raise DriverError("open_failed", f"打开授权页失败：{exc}") from exc
            # 页面落地后再给 DOM 一点时间，避免把"填表时元素还没渲染"当成等待
            with contextlib.suppress(Exception):
                await page.wait_for_selector(
                    "input, button", timeout=3_000, state="attached"
                )
            await report(
                "登录",
                "ok",
                f"授权页已就绪（{time.monotonic() - goto_started:.1f}s）",
            )

        async def say(text: str) -> None:
            # 用动作前缀当步骤名，避免所有动作挤在同一条「登录」里看不出耗时
            name = "登录"
            for key in ("填写邮箱", "填写密码", "填写 2FA", "邮箱验证码", "同意授权", "Cloudflare", "要求邮箱"):
                if text.startswith(key):
                    name = key.replace("填写 ", "").replace("同意授权页", "授权同意")
                    break
            await report(name, "run", text)

        try:
            await drive(page, email, password, secret, captured, wait, say, self._mail())
        except RuntimeError as exc:
            raise DriverError("browser_blocked", str(exc)[:200]) from exc

        # 关键：不要一拿到页面状态就关页/结束。回调请求可能滞后几十毫秒，
        # 这里给 8 秒宽限期，边等边看 URL，避免"登录成功但界面被删"。
        if not captured.get("code"):
            for _ in range(40):
                await asyncio.sleep(0.2)
                if captured.get("code"):
                    break
                try:
                    if "localhost:1455" in page.url or "/auth/callback" in page.url:
                        await report("换取 token", "run", "已跳转回调地址，等待 code 落地")
                except Exception:  # noqa: BLE001
                    break

        if not captured.get("code"):
            raise DriverError(
                "callback_missing",
                f"浏览器里等了 {wait}s 仍未拿到回调 code；窗口已保留，可手动看一眼停在哪一页",
                detail="页面未关闭，便于排查；若要自动重试请把 REAUTH_BROWSER_WAIT 调大",
            )
        if captured.get("state") and captured["state"] != pkce.state:
            raise DriverError("state_mismatch", "授权 state 不匹配，重试一次")

        await report("换取 token", "run", "读取网页会话")
        t_web = time.monotonic()
        web: dict[str, Any] = {}
        try:
            response = await context.request.get("https://chatgpt.com/api/auth/session", timeout=1_200)
            if response.ok:
                web = await response.json()
        except Exception:  # noqa: BLE001
            web = {}
        web_s = time.monotonic() - t_web

        await self._pool.release(slot)
        t_ex = time.monotonic()
        tokens = await self._exchange(captured["code"], pkce.verifier)
        await report("换取 token", "run", f"授权码换 token 完成（{time.monotonic() - t_ex:.1f}s）")
        session = self._merge(web, tokens)
        if session.email and email and session.email.lower() != email.lower():
            raise DriverError(
                "wrong_account",
                f"拿到的令牌属于 {session.email}，与目标 {email} 不一致，已丢弃",
                detail="同一浏览器 profile 复用了其他账号的会话",
            )
        if not session.access_token:
            raise DriverError("no_access_token", "授权成功但未取到 access_token")
        if not session.refresh_token and self.settings.require_refresh_token:
            raise DriverError("no_refresh_token", "没拿到 refresh_token，本次文件不可用")
        await report(
            "换取 token",
            "ok",
            f"已换出 access/refresh/id token（读会话 {web_s:.1f}s）",
        )
        return session

    async def _exchange(self, code: str, verifier: str) -> dict[str, Any]:
        kwargs: dict[str, Any] = {"timeout": 60.0}
        if self.settings.proxy_url:
            kwargs["proxy"] = self.settings.proxy_url
        try:
            async with httpx.AsyncClient(**kwargs) as client:
                response = await client.post(
                    f"{AUTH_HOST}/oauth/token",
                    data={
                        "grant_type": "authorization_code",
                        "code": code,
                        "redirect_uri": REDIRECT_URI,
                        "client_id": CLIENT_ID,
                        "code_verifier": verifier,
                    },
                    headers={"content-type": "application/x-www-form-urlencoded", "accept": "application/json"},
                )
        except Exception as exc:  # noqa: BLE001
            raise DriverError("network", f"换 token 请求失败：{exc}") from exc
        if response.status_code >= 400:
            raise DriverError(
                "token_exchange_failed",
                f"授权码换 token 失败（HTTP {response.status_code}）",
                detail=(response.text or "")[:300],
            )
        data = response.json()
        if not isinstance(data, dict) or not data.get("access_token"):
            raise DriverError("token_exchange_failed", "token 接口未返回 access_token")
        return data

    def _merge(self, web: dict[str, Any], tokens: dict[str, Any]) -> Session:
        access = str(tokens.get("access_token") or "")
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
            refresh_token=str(tokens.get("refresh_token") or ""),
            id_token=str(tokens.get("id_token") or ""),
            session_token=str(web.get("sessionToken") or ""),
            email=str(user.get("email") or claims.get("email") or "").lower(),
            account_id=str(claims.get("account_id") or ""),
            user_id=str(claims.get("user_id") or ""),
            plan_type=str(claims.get("plan_type") or "").lower(),
            expires_at=expires_at,
            driver=self.name,
        )
