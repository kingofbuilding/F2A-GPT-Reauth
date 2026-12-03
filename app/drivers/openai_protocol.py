"""协议驱动：纯 HTTP 完成「网页会话登录 + Codex PKCE 授权码换 token」。

链路（不依赖任何 CPA / sub2api 后端）：

    GET  chatgpt.com/api/auth/csrf                    -> csrfToken
    POST chatgpt.com/api/auth/signin/openai           -> 上游 auth_url
    GET  auth.openai.com/...                          -> 落地登录页 / 设置 oai-did
    POST sentinel.openai.com/backend-api/sentinel/req  -> openai-sentinel-token
    POST auth.openai.com/api/accounts/authorize/continue  {"username":{"value":邮箱,"kind":"email"}}
    POST auth.openai.com/api/accounts/password/verify     {"password":"明文"}      ← 注意仍是字符串
    POST auth.openai.com/api/accounts/mfa/verify          {"code","type","id"}    ← 要 type/id
    跟随 continue_url 直到 callback
    GET  chatgpt.com/api/auth/session                 -> sessionToken
    GET  auth.openai.com/oauth/authorize (自建 PKCE)   -> 静默 302 带 code
    POST auth.openai.com/oauth/token                  -> access/refresh/id token

2026-12 实测：auth.openai.com 的账号类接口把 `username` 从 string 改成了
`{"value","kind"}` 对象，`mfa/*` 增加了 `type` / `id` 必填，`state` 变成未知
参数（传了直接 400）。所以本驱动不再硬编码单一形状，而是：

  1. 先按当前已知形状发；
  2. 若返回 400，按 `error.code` / `error.param` 做一次定向修复
     （unknown_parameter 删字段、invalid_type 包/拆对象、
       missing_required_parameter 从上下文补值），最多 3 轮。

这样上游再改字段名/类型时，多数情况能自愈；自愈失败也会把
`error.code + error.param` 原样抛到前端，而不是一句「HTTP 400」。
"""

from __future__ import annotations

import asyncio
import json
import time
import uuid

import httpx
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

from ..config import Settings
from ..device import get_device_id, mode_of
from ..jwtutil import decode_payload, extract_claims, iso_from_epoch
from ..mailbox import ImapCodeFetcher, MailConfig
from ..pkce import REDIRECT_URI, Pkce
from ..totp import totp_candidates
from .base import DriverError, Session, StepReporter
from .fingerprint import browser_headers, chrome_profile, datadog_headers
from .sentinel import fetch_sentinel_token, new_device_id, sentinel_headers
from .transport import open_client

CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"
AUTH_HOST = "https://auth.openai.com"
AUTHORIZE_URL = f"{AUTH_HOST}/oauth/authorize"
TOKEN_URL = f"{AUTH_HOST}/oauth/token"
ORIGINATOR = "codex_cli_rs"
# 参考实现只用这四项；api.connectors.* 与 originator 那套来自别的客户端，
# 是否影响 consent/phone 分支未验证，所以做成开关而不是默认。
SCOPES = "openid profile email offline_access"
SCOPES_EXTENDED = "openid profile email offline_access api.connectors.read api.connectors.invoke"

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/139.0.0.0 Safari/537.36"
)

BASE_HEADERS = {
    "user-agent": UA,
    "accept-language": "en-US,en;q=0.9",
    "sec-ch-ua": '"Chromium";v="139", "Not-A.Brand";v="24"',
    "sec-ch-ua-mobile": "?0",
    "sec-ch-ua-platform": '"Windows"',
    "sec-fetch-dest": "document",
    "sec-fetch-mode": "navigate",
    "sec-fetch-site": "same-site",
    "upgrade-insecure-requests": "1",
}

PAGE_PASSWORD = {"login_password", "password", "login_password_page"}
PAGE_MFA = {"mfa", "mfa_totp", "login_mfa", "mfa_challenge", "totp", "mfa_verify", "login_mfa_totp"}
PAGE_EMAIL_OTP = {"email_otp", "login_email_otp", "email_verification", "email_otp_verification"}
PAGE_PHONE = {"add_phone", "phone_verification", "add_phone_number", "phone_otp"}
PAGE_CAPTCHA = {"arkose", "captcha", "challenge", "human_verification", "turnstile"}

MAX_REPAIRS = 3
MAX_HOPS = 14


def build_authorize_url(pkce: Pkce, extended: bool = False) -> str:
    params = {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "scope": SCOPES_EXTENDED if extended else SCOPES,
        "code_challenge": pkce.challenge,
        "code_challenge_method": "S256",
        "state": pkce.state,
    }
    if extended:
        params.update(
            {
                "id_token_add_organizations": "true",
                "codex_cli_simplified_flow": "true",
                "originator": ORIGINATOR,
            }
        )
    return f"{AUTHORIZE_URL}?{urlencode(params)}"


# --------------------------------------------------------------------------- #
# 纯函数：按上游报错修复请求体（可单测，不依赖网络）
# --------------------------------------------------------------------------- #


def repair_body(body: dict[str, Any], ctx: dict[str, Any], error: Any) -> dict[str, Any] | None:
    """根据 error{code,param} 返回修复后的新 body；无法修复返回 None。"""
    if not isinstance(error, dict) or not isinstance(body, dict):
        return None
    code = str(error.get("code") or "")
    param = str(error.get("param") or "")
    if not param:
        return None

    if code == "unknown_parameter":
        if param in body:
            fixed = dict(body)
            fixed.pop(param, None)
            return fixed
        return None

    if code == "invalid_type":
        if param not in body:
            return None
        value = body[param]
        fixed = dict(body)
        if isinstance(value, str):
            fixed[param] = {"value": value, "kind": "email"} if param == "username" else {"value": value}
            return fixed
        if isinstance(value, dict) and "value" in value:
            fixed[param] = value["value"]
            return fixed
        return None

    if code == "missing_required_parameter":
        root, _, sub = param.partition(".")
        if root in body:
            if not sub:
                return None
            current = body[root]
            if not isinstance(current, dict) or sub in current:
                return None
            fill = "email" if sub == "kind" else ctx.get(param) or ctx.get(sub)
            if fill is None:
                return None
            fixed = dict(body)
            fixed[root] = {**current, sub: fill}
            return fixed
        fill = ctx.get(root)
        if fill is None:
            return None
        fixed = dict(body)
        fixed[root] = fill
        return fixed

    return None


def page_type(payload: dict[str, Any]) -> str:
    page = payload.get("page")
    if isinstance(page, dict):
        value = str(page.get("type") or "").strip().lower()
        if value:
            return value
    return str(payload.get("type") or "").strip().lower()


def page_payload(payload: dict[str, Any]) -> dict[str, Any]:
    page = payload.get("page")
    if isinstance(page, dict):
        inner = page.get("payload")
        if isinstance(inner, dict):
            return inner
    inner = payload.get("payload")
    return inner if isinstance(inner, dict) else {}


def pick_mfa_factor(payload: dict[str, Any]) -> dict[str, Any]:
    """从 MFA 页 payload 里挑一个 totp 因子，兼容多种嵌套写法。"""
    inner = page_payload(payload)
    factors = inner.get("factors") or payload.get("factors") or []

    def kind_of(item: dict[str, Any]) -> str:
        return str(item.get("factor_type") or item.get("type") or "").lower()

    if isinstance(factors, list) and factors:
        for item in factors:
            if isinstance(item, dict) and kind_of(item) in {"totp", "authenticator", "otp", "software_token"}:
                return item
        # 有因子列表但全是 passkey：绝不退回 passkey，否则会把会话打废
        return {}
    nested = inner.get("mfa") if isinstance(inner.get("mfa"), dict) else {}
    merged: dict[str, Any] = {**nested, **inner}
    for key in ("id", "challenge_id", "mfa_challenge_id", "factor_id"):
        if merged.get(key):
            return merged
    return merged if merged else {}


class ProtocolDriver:
    name = "protocol"

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.profile = chrome_profile(settings.impersonate or "")
        self.headers = browser_headers(self.profile)
        self.ua = self.headers["user-agent"]

    # ------------------------------------------------------------------ #

    async def login(self, email: str, password: str, secret: str, report: StepReporter | None = None) -> Session:
        report = report or StepReporter()
        started = time.monotonic()
        ctx: dict[str, Any] = {"username": email, "password": password, "type": "totp"}
        # 同一邮箱固定 oai-did：换新 did 等于换设备，最容易触发邮箱验证码
        device_id = get_device_id(self.settings.data_dir, email, mode_of())
        # 全程共用一份 PKCE：登录阶段拿到的 code 必须用同一个 verifier 去换
        pkce = Pkce.create()

        async with open_client(
            self.settings,
            headers={**self.headers, "origin": "https://chatgpt.com", "referer": "https://chatgpt.com/"},
            impersonate="" if not self.settings.impersonate else self.profile["impersonate"],
        ) as client:
            for domain in (".auth.openai.com", "auth.openai.com", ".openai.com", ".chatgpt.com"):
                client.set_cookie("oai-did", device_id, domain=domain)

            await report("建立会话", "run", "建立授权会话")
            auth_url = await self._signin_entry(client, email, device_id, pkce)
            entry = await self._bootstrap(client, auth_url)
            if entry.get("_kind") == "code":
                await report("建立会话", "ok", "入口已直接回调")
            else:
                await report("建立会话", "ok", f"落地 {entry.get('url', AUTH_HOST).split('?')[0]}")

            sentinel = await fetch_sentinel_token(client, device_id, "authorize_continue")

            await report("登录", "run", "提交邮箱")
            payload, status = await self._post_adaptive(
                client,
                "/api/accounts/authorize/continue",
                {"username": {"value": email, "kind": "email"}},
                ctx,
                sentinel=sentinel,
                device_id=device_id,
                referer=f"{AUTH_HOST}/log-in",
            )
            await report("登录", "ok", f"账号已识别（page={page_type(payload) or 'n/a'}）")

            code = ""
            loaded: set[str] = set()
            for _hop in range(MAX_HOPS):
                kind = page_type(payload)

                # 关键：新流程是有状态的，必须先 GET 当前 continue_url 把
                # 「授权步骤」推进到该页，否则直接 POST 会 400 Invalid authorization step。
                step_url = str(payload.get("continue_url") or "")
                if step_url.startswith(REDIRECT_URI):
                    # 授权完成：服务端直接把回调地址给我们了，别再 GET 它
                    code = parse_qs(urlparse(step_url).query).get("code", [""])[0]
                    break
                if step_url and step_url not in loaded:
                    loaded.add(step_url)
                    moved = await self._walk(client, step_url)
                    if moved[0] == "code":
                        code = moved[1]
                        break
                    if moved[0] == "html" and str(moved[1]).startswith("http"):
                        # 最终落地 URL（通常带 ?auth_page=...）——Referer 必须用它
                        step_url = str(moved[1])
                    if moved[0] == "json" and isinstance(moved[1], dict) and page_type(moved[1]):
                        payload = moved[1]
                        continue

                if kind in PAGE_PHONE:
                    raise DriverError("add_phone_required", "该账号被要求绑定手机号，无法纯协议登录")
                if kind in PAGE_CAPTCHA:
                    raise DriverError("captcha_required", "触发人机验证，请改用 browser 驱动")
                if kind in PAGE_EMAIL_OTP:
                    # 账号被强制要求邮箱验证码时，只有收信这一条路；配了 IMAP 就先走它
                    if self._mail_ready() and not ctx.get("otp_mail"):
                        ctx["otp_mail"] = 1
                        await report("2FA", "run", "触发邮箱验证码并收信")
                        mailed = await self._submit_email_otp(client, ctx, device_id, report)
                        if mailed is not None:
                            payload, status = mailed
                            loaded.clear()
                            await report("2FA", "ok", "邮箱验证码已通过")
                            continue

                    # 否则先试着「改用密码登录」：重新 continue + screen_hint=login
                    if password and not ctx.get("pwd_switch"):
                        ctx["pwd_switch"] = 1
                        await report("登录", "run", "验证页 → 切到密码登录")
                        switched = await self._request_password_screen(
                            client, email, ctx, device_id, report
                        )
                        if switched is not None:
                            payload, status = switched
                            loaded.clear()
                            if payload.get("_code"):
                                code = str(payload["_code"])
                                break
                            await report("登录", "ok", f"已切到密码登录（page={page_type(payload)}）")
                            continue

                    # 再退一步：重建会话（换设备 id）重来一次
                    if not ctx.get("otp_retry"):
                        ctx["otp_retry"] = 1
                        await report("登录", "run", "命中邮箱验证页，重建会话后重试一次")
                        # 重建会话但保留同一设备标识，避免被判"又一台新设备"
                        auth_url = await self._signin_entry(client, email, device_id, pkce)
                        await self._warm(client, auth_url)
                        sentinel = await fetch_sentinel_token(client, device_id, "authorize_continue")
                        payload, status = await self._post_adaptive(
                            client,
                            "/api/accounts/authorize/continue",
                            {"username": {"value": email, "kind": "email"}},
                            ctx,
                            sentinel=sentinel,
                            device_id=device_id,
                            referer=f"{AUTH_HOST}/log-in",
                        )
                        loaded.clear()
                        await report("登录", "ok", f"重试后 page={page_type(payload) or 'n/a'}")
                        continue

                    raise DriverError(
                        "email_otp_required",
                        "密码入口被上游关掉，两次都在「验证邮箱」页停下：该账号可能真的只开了邮箱验证码登录。"
                        "纯协议无法收信，需接 IMAP 或改 browser 驱动。",
                        detail=json.dumps(
                            {
                                "page": page_type(payload),
                                "continue_url": str(payload.get("continue_url") or "")[:200],
                                "backend": getattr(client, "backend", ""),
                                "password_switch_tried": bool(ctx.get("pwd_switch")),
                                "attempts": ctx.get("attempts", []),
                            },
                            ensure_ascii=False,
                        ),
                    )

                if kind in PAGE_PASSWORD:
                    await report("登录", "run", "提交密码")
                    # 参考实现给密码步单独取一次 sentinel（flow=password_verify），
                    # 复用 authorize_continue 的 token 容易被判失效。
                    pwd_sentinel = await fetch_sentinel_token(client, device_id, "password_verify") or sentinel
                    try:
                        payload, status = await self._post_adaptive(
                            client,
                            "/api/accounts/password/verify",
                            {"password": password},
                            ctx,
                            sentinel=pwd_sentinel,
                            device_id=device_id,
                            referer=step_url or f"{AUTH_HOST}/log-in/password",
                        )
                    except DriverError as exc:
                        if exc.code not in {"invalid_state", "invalid_auth_step"}:
                            raise self._friendly(exc) from exc
                        # 参考实现的定点恢复：重访当前步骤页，换新 sentinel 再试一次
                        await report("登录", "warn", f"{exc.code}，重访密码页后重试")
                        await self._walk(client, step_url or f"{AUTH_HOST}/log-in/password")
                        pwd_sentinel = await fetch_sentinel_token(client, device_id, "password_verify")
                        try:
                            payload, status = await self._post_adaptive(
                                client,
                                "/api/accounts/password/verify",
                                {"password": password},
                                ctx,
                                sentinel=pwd_sentinel,
                                device_id=device_id,
                                referer=step_url or f"{AUTH_HOST}/log-in/password",
                            )
                        except DriverError as retry_exc:
                            raise self._friendly(retry_exc) from retry_exc
                    if status == 401 or str(_err_code(payload)) == "invalid_username_or_password":
                        raise DriverError("invalid_password", "密码被拒绝（密码错误，或该账号已改用 passkey/邮箱码）")
                    await report("登录", "ok", "密码校验通过")
                    continue

                if kind in PAGE_MFA:
                    ctx["mfa_payload"] = page_payload(payload)
                    factor = pick_mfa_factor(payload)
                    if not factor:
                        raise DriverError(
                            "mfa_no_totp_factor",
                            "该账号的 2FA 只有 passkey / 其他验证器，没有 TOTP，无法纯协议通过",
                        )
                    ctx["id"] = str(factor.get("id") or "")
                    ctx["type"] = "totp"
                    # challenge 页地址用 payload.factor_id（与 URL 段一致），提交体用 factor.id
                    challenge_id = str(page_payload(payload).get("factor_id") or "")
                    ctx["mfa_url"] = (
                        str(payload.get("continue_url") or "")
                        or (f"{AUTH_HOST}/mfa-challenge/{challenge_id}" if challenge_id else f"{AUTH_HOST}/mfa")
                    )
                    await self._walk(client, ctx["mfa_url"])

                    await report("2FA", "run", "本地生成动态码")
                    try:
                        payload, status = await self._submit_totp(
                            client, secret, ctx, sentinel, device_id, report
                        )
                    except DriverError as exc:
                        raise self._friendly(exc) from exc
                    if status >= 400:
                        raise DriverError(
                            "mfa_failed",
                            "2FA 校验失败（密钥不匹配或接口字段变更）",
                            detail=str(_err_text(payload) or page_type(payload))[:400],
                        )
                    await report("2FA", "ok", "动态码已通过")
                    continue

                if "consent" in kind or "workspace" in kind or "organization" in kind or (
                    "consent" in str(payload.get("continue_url") or "")
                    or "sign-in-with-chatgpt" in str(payload.get("continue_url") or "")
                ):
                    await report("登录", "run", "处理授权同意 / workspace")
                    code = await self._handle_consent(client, payload, device_id, report)
                    if code:
                        await report("登录", "ok", "同意页已通过")
                        break

                # 其它页（consent / workspace / 未知）：continue_url 已在循环开头加载过，
                # 说明已经落到尽头页面，交给后面的会话探测判断
                if not step_url or step_url in loaded:
                    break
                moved = await self._advance(client, payload)
                if moved[0] == "code":
                    code = moved[1]
                    break
                if moved[0] == "json":
                    payload = moved[1]
                    continue
                break

            await report("换取 token", "run", "获取网页会话")
            web_session = await self._fetch_web_session(client)
            if not web_session.get("accessToken"):
                # 会话没建立：可能回调已捕获但 cookie 未落地，再等一轮
                await asyncio.sleep(1.0)
                web_session = await self._fetch_web_session(client)
            await report("换取 token", "ok", "sessionToken 已获取" if web_session.get("sessionToken") else "仅有 cookie 会话")

            await report("换取 token", "run", "Codex PKCE 授权")
            tokens, warnings = await self._exchange_codex_tokens(client, pkce, code)
            await report(
                "换取 token",
                "ok" if tokens.get("refresh_token") else "warn",
                "access/refresh/id 已获取" if tokens.get("refresh_token") else "只有 access_token",
            )

            if time.monotonic() - started > self.settings.timeout:
                raise DriverError("timeout", "登录总耗时超时")

        session = self._merge(web_session, tokens, warnings)
        if not session.access_token:
            raise DriverError("no_access_token", "登录成功但未取到 access_token")
        if not session.refresh_token and self.settings.require_refresh_token:
            # 与参考实现一致：宁可这次失败，也不交付几小时后就 401 的文件
            raise DriverError(
                "no_refresh_token",
                "没拿到 refresh_token，本次文件不可用（access_token 过期即失效），已丢弃",
                detail="第二段 Codex PKCE 授权未拿到 code；检查出口稳定性后重试",
            )
        return session

    # ------------------------------------------------------------------ #
    # 入口
    # ------------------------------------------------------------------ #

    async def _signin_entry(self, client: Any, email: str, device_id: str, pkce: Pkce | None = None) -> str:
        """返回上游登录入口。

        实测（同账号/同设备/同出口）：
          直接 GET auth.openai.com/oauth/authorize  -> continue 200 page=login_password
          经 chatgpt.com/api/auth/signin/openai     -> continue 200 page=email_otp_verification
        所以默认走 direct；nextauth 保留为开关，便于兼容个别账号。
        """
        if (self.settings.entry or "direct").lower() != "nextauth":
            for domain in (".auth.openai.com", "auth.openai.com", ".openai.com", ".chatgpt.com"):
                client.set_cookie("oai-did", device_id, domain=domain)
            return build_authorize_url(pkce or Pkce.create())

        return await self._signin_entry_nextauth(client, email, device_id)

    async def _signin_entry_nextauth(self, client: Any, email: str, device_id: str) -> str:
        """首页预热 → csrf → signin。参考实现带的 login_hint / screen_hint 不能省：
        缺 login_hint 时服务端不知道你要登哪个号，更容易走到验证页。"""
        try:
            await client.get(
                "https://chatgpt.com/auth/login",
                headers={
                    **self.headers,
                    "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
                    "upgrade-insecure-requests": "1",
                },
                follow_redirects=True,
            )
        except Exception:  # noqa: BLE001
            pass

        csrf = ""
        try:
            response = await client.get(
                "https://chatgpt.com/api/auth/csrf",
                headers={"accept": "application/json", "referer": "https://chatgpt.com/"},
            )
            if response.status_code == 200:
                csrf = str(response.json().get("csrfToken") or "")
        except Exception:  # noqa: BLE001
            csrf = ""

        if csrf:
            query = urlencode(
                {
                    "prompt": "login",
                    "ext-oai-did": device_id,
                    "auth_session_logging_id": str(uuid.uuid4()),
                }
            )
            try:
                response = await client.post(
                    f"https://chatgpt.com/api/auth/signin/openai?{query}",
                    data={"callbackUrl": "https://chatgpt.com/", "csrfToken": csrf, "json": "true"},
                    headers={
                        "content-type": "application/x-www-form-urlencoded",
                        "origin": "https://chatgpt.com",
                        "referer": "https://chatgpt.com/auth/login",
                        "accept": "application/json",
                    },
                    follow_redirects=True,
                )
                if response.status_code < 400:
                    url = str(response.json().get("url") or "")
                    if url.startswith("https://auth.openai.com"):
                        return url
            except Exception:  # noqa: BLE001
                pass

        # 兜底：直接用自建 authorize URL 进入登录页
        return build_authorize_url(Pkce.create())

    async def _warm(self, client: Any, url: str) -> dict[str, Any]:
        """GET 授权入口，跟到登录页；顺带把 oai-did 等 cookie 落地。"""
        current = url
        for _ in range(10):
            try:
                response = await client.get(current, headers={**self.headers, "referer": "https://chatgpt.com/"})
            except Exception as exc:  # noqa: BLE001
                raise DriverError("network", f"无法访问登录入口：{exc}") from exc
            location = response.headers.get("location") or ""
            if location.startswith(REDIRECT_URI):
                query = parse_qs(urlparse(location).query)
                return {"_kind": "code", "code": query.get("code", [""])[0]}
            if location.startswith("http"):
                current = location
                continue
            if location.startswith("/"):
                current = AUTH_HOST + location
                continue
            if response.status_code >= 400:
                raise DriverError(
                    "entry_failed",
                    f"登录入口返回 HTTP {response.status_code}",
                    detail=(response.text or "")[:300],
                )
            return {"_kind": "page", "status": response.status_code, "url": str(response.url)}
        return {"_kind": "page", "url": current}

    # ------------------------------------------------------------------ #
    # 页面推进
    # ------------------------------------------------------------------ #

    async def _advance(self, client: Any, payload: dict[str, Any]) -> tuple[str, Any]:
        """顺着 continue_url 走一步：可能拿到 code、新 page、或落到网页。"""
        url = str(payload.get("continue_url") or payload.get("_location") or "")
        if not url:
            return ("none", None)
        return await self._walk(client, url)

    async def _walk(self, client: Any, url: str) -> tuple[str, Any]:
        """从给定 URL 手动跟跳转；返回 ("code", code) / ("json", page) / ("html", url) / ("none", None)。"""
        if str(url).startswith(REDIRECT_URI):
            return ("code", parse_qs(urlparse(url).query).get("code", [""])[0])
        current = url
        for _ in range(MAX_HOPS):
            response = None
            last_error: Exception | None = None
            for attempt in range(3):
                try:
                    response = await client.get(
                        current,
                        headers={
                            **self.headers,
                            "referer": f"{AUTH_HOST}/log-in",
                            "accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
                        },
                    )
                    break
                except Exception as exc:  # noqa: BLE001
                    last_error = exc
                    await asyncio.sleep(0.6 + attempt * 0.8)
            if response is None:
                # curl_cffi 在这一跳上偶尔被上游直接掐断（curl 52）；
                # 换普通 httpx 再试一次，TTFB 差异不影响授权结果
                try:
                    async with httpx.AsyncClient(
                        timeout=30.0, proxy=self.settings.proxy_url or None, follow_redirects=False
                    ) as plain:
                        response = await plain.get(
                            current,
                            headers={**self.headers, "referer": f"{AUTH_HOST}/log-in"},
                        )
                except Exception as exc:  # noqa: BLE001
                    raise DriverError("network", f"跟随跳转失败（{current[:60]}）：{last_error or exc}")
            location = response.headers.get("location") or ""
            if location.startswith(REDIRECT_URI):
                query = parse_qs(urlparse(location).query)
                return ("code", query.get("code", [""])[0])
            if location.startswith("http"):
                current = location
                continue
            if location.startswith("/"):
                current = AUTH_HOST + location
                continue
            ctype = response.headers.get("content-type", "")
            if "json" in ctype:
                try:
                    data = response.json()
                except Exception:  # noqa: BLE001
                    return ("none", None)
                if isinstance(data, dict):
                    return ("json", data)
                return ("none", None)
            return ("html", str(response.url))
        return ("none", None)

    # ------------------------------------------------------------------ #
    # 表单提交（带自修复）
    # ------------------------------------------------------------------ #

    @staticmethod
    def _friendly(exc: "DriverError") -> "DriverError":
        """把上游原始错误码翻成用户能行动的说法；未知码原样保留。"""
        mapping = {
            "invalid_username_or_password": ("invalid_password", "密码错误，或该账号已改用 passkey / 邮箱验证码"),
            "invalid_authorization_step": (
                "step_invalid",
                "上游拒绝了步骤顺序（协议疑似又变了），可跑 tools/diagnose_authorize.py 复现",
            ),
            "invalid_type": ("contract_changed", "接口字段类型变了（协议疑似又变了）"),
            "unknown_parameter": ("contract_changed", "上游不认某个参数了（协议疑似又变了）"),
            "missing_required_parameter": ("contract_changed", "上游要求新的必填参数（协议疑似又变了）"),
            "invalid_grant": ("refresh_expired", "授权码/refresh_token 已失效"),
        }
        if exc.code in mapping:
            new_code, message = mapping[exc.code]
            return DriverError(new_code, f"{message}｜原始：{exc.code}", detail=exc.detail)
        return exc

    def _mail_ready(self) -> bool:
        return bool(
            getattr(self.settings, "imap_host", "")
            and getattr(self.settings, "imap_user", "")
            and getattr(self.settings, "imap_password", "")
        )

    async def _submit_email_otp(
        self, client: Any, ctx: dict[str, Any], device_id: str, report: StepReporter
    ) -> tuple[dict[str, Any], int] | None:
        """触发验证码邮件 → IMAP 取码 → 提交。失败返回 None，交给后续兜底。"""
        fetcher = ImapCodeFetcher(
            MailConfig(
                host=self.settings.imap_host,
                port=self.settings.imap_port,
                user=self.settings.imap_user,
                password=self.settings.imap_password,
            )
        )
        since = time.time()
        headers = {**sentinel_headers(await fetch_sentinel_token(client, device_id, "authorize_continue")), "oai-device-id": device_id}
        for path, method in (
            ("/api/accounts/email-otp/resend", "POST"),
            ("/api/accounts/email-otp/send", "GET"),
        ):
            try:
                if method == "POST":
                    await client.post(f"{AUTH_HOST}{path}", json={}, headers={**headers, "content-type": "application/json", "origin": AUTH_HOST, "referer": f"{AUTH_HOST}/email-verification"})
                else:
                    await client.get(f"{AUTH_HOST}{path}", headers={**self.headers, "referer": f"{AUTH_HOST}/email-verification"})
            except Exception:  # noqa: BLE001
                continue

        await report("2FA", "run", "等待验证码邮件")
        code = await asyncio.to_thread(
            fetcher.wait_for_code, since, getattr(self.settings, "imap_timeout", 150.0)
        )
        if not code:
            await report("2FA", "warn", f"没等到验证码邮件{f'（{fetcher.last_error}）' if fetcher.last_error else ''}")
            return None

        await report("2FA", "run", f"已取到验证码 {code[:2]}****")
        sentinel = await fetch_sentinel_token(client, device_id, "authorize_continue")
        try:
            payload, status = await self._post_adaptive(
                client,
                "/api/accounts/email-otp/validate",
                {"code": code},
                ctx,
                sentinel=sentinel,
                device_id=device_id,
                referer=f"{AUTH_HOST}/email-verification",
            )
        except DriverError as exc:
            await report("2FA", "warn", f"验证码提交失败：{exc.code}")
            return None
        if status >= 400:
            await report("2FA", "warn", f"验证码被拒：HTTP {status}")
            return None
        return payload, status

    async def _bootstrap(self, client: Any, auth_url: str) -> dict[str, Any]:
        """打开授权入口；若没拿到 login_session，按参考实现再打 /api/oauth/oauth2/auth。"""
        landing = await self._warm(client, auth_url)
        if landing.get("_kind") == "code":
            return landing

        names = {getattr(c, "name", str(c)) for c in client.cookies.jar}
        if "login_session" in names:
            return landing

        query = auth_url.split("?", 1)[1] if "?" in auth_url else ""
        try:
            await client.get(
                f"{AUTH_HOST}/api/oauth/oauth2/auth?{query}",
                headers={**self.headers, "referer": "https://chatgpt.com/"},
                follow_redirects=True,
            )
        except Exception:  # noqa: BLE001
            pass
        return landing

    def _workspace_id(self, client: Any) -> str:
        """从 oai-client-auth-session cookie 里取 workspace id。"""
        raw = ""
        for cookie in client.cookies.jar:
            if getattr(cookie, "name", "") == "oai-client-auth-session":
                raw = str(getattr(cookie, "value", "") or "")
                break
        if not raw:
            return ""
        from urllib.parse import unquote

        for candidate in (raw, unquote(raw)):
            try:
                data = json.loads(candidate)
            except Exception:  # noqa: BLE001
                continue
            if isinstance(data, dict) and isinstance(data.get("client_auth_session"), dict):
                data = data["client_auth_session"]
            if isinstance(data, dict):
                workspaces = data.get("workspaces") or []
                if workspaces and isinstance(workspaces[0], dict):
                    return str(workspaces[0].get("id") or "")
        return ""

    async def _handle_consent(
        self, client: Any, payload: dict[str, Any], device_id: str, report: StepReporter
    ) -> str:
        """同意页 / workspace / organization 选择。返回 code，失败返回空串。"""
        consent_url = str(payload.get("continue_url") or f"{AUTH_HOST}/sign-in-with-chatgpt/codex/consent")
        if consent_url.startswith("/"):
            consent_url = AUTH_HOST + consent_url

        moved = await self._walk(client, consent_url)
        if moved[0] == "code":
            return moved[1]

        headers = {**sentinel_headers(await fetch_sentinel_token(client, device_id, "authorize_continue")), "oai-device-id": device_id}
        workspace_id = self._workspace_id(client)
        if not workspace_id:
            await report("登录", "warn", "未解出 workspace，直接跟随同意页")
            follow = await self._walk(client, consent_url)
            return follow[1] if follow[0] == "code" else ""

        body, status = await self._post(
            client,
            f"{AUTH_HOST}/api/accounts/workspace/select",
            {"workspace_id": workspace_id},
            extra_headers=headers,
            referer=consent_url,
        )
        location = str(body.get("_location") or "")
        if "code=" in location:
            return parse_qs(urlparse(location).query).get("code", [""])[0]

        if status == 200:
            data = body.get("data") if isinstance(body.get("data"), dict) else {}
            orgs = data.get("orgs") or []
            if orgs and isinstance(orgs[0], dict):
                org = orgs[0]
                org_id = str(org.get("id") or "")
                projects = org.get("projects") or []
                project_id = str((projects[0] or {}).get("id") or "") if projects else ""
                if org_id:
                    org_body: dict[str, Any] = {"org_id": org_id}
                    if project_id:
                        org_body["project_id"] = project_id
                    org_payload, org_status = await self._post(
                        client,
                        f"{AUTH_HOST}/api/accounts/organization/select",
                        org_body,
                        extra_headers=headers,
                        referer=str(body.get("continue_url") or consent_url),
                    )
                    org_location = str(org_payload.get("_location") or "")
                    if "code=" in org_location:
                        return parse_qs(urlparse(org_location).query).get("code", [""])[0]
                    next_url = str(org_payload.get("continue_url") or "")
                    if next_url:
                        walked = await self._walk(client, next_url)
                        if walked[0] == "code":
                            return walked[1]

            next_url = str(body.get("continue_url") or "")
            if next_url:
                walked = await self._walk(client, next_url)
                if walked[0] == "code":
                    return walked[1]
        return ""

    async def _request_password_screen(
        self,
        client: Any,
        email: str,
        ctx: dict[str, Any],
        device_id: str,
        report: StepReporter,
    ) -> tuple[dict[str, Any], int] | None:
        """「改用密码登录」的协议动作。

        实测：在 /email-verification 页重新 POST authorize/continue，并带
        screen_hint="login"，服务端直接回 page=login_password。
        单纯 GET /log-in/password 再 POST 密码会被拒（400 invalid_auth_step / 409 invalid_state），
        所以必须先让服务端把当前步骤切回密码页。
        """
        sentinel = await fetch_sentinel_token(client, device_id, "authorize_continue")
        body = {"username": {"value": email, "kind": "email"}, "screen_hint": "login"}
        try:
            payload, status = await self._post_adaptive(
                client,
                "/api/accounts/authorize/continue",
                body,
                ctx,
                sentinel=sentinel,
                device_id=device_id,
                referer=f"{AUTH_HOST}/log-in",
            )
        except DriverError as exc:
            await report("登录", "warn", f"切密码登录未生效：{exc.code}")
            return None
        if status >= 400:
            return None
        if page_type(payload) in PAGE_EMAIL_OTP:
            await report("登录", "warn", "服务端仍停在验证页")
            return None
        return payload, status

    async def _post_adaptive(
        self,
        client: Any,
        path: str,
        body: dict[str, Any],
        ctx: dict[str, Any],
        *,
        sentinel: str = "",
        device_id: str = "",
        referer: str = "",
    ) -> tuple[dict[str, Any], int]:
        attempt_body = dict(body)
        last: tuple[dict[str, Any], int] = ({}, 0)
        for _ in range(MAX_REPAIRS + 1):
            payload, status = await self._post(
                client,
                f"{AUTH_HOST}{path}",
                attempt_body,
                extra_headers={**sentinel_headers(sentinel), "oai-device-id": device_id} if device_id else sentinel_headers(sentinel),
                referer=referer,
            )
            last = (payload, status)
            _trace(ctx, path.split("/")[-1], status, page_type(payload) or _err_code(payload))
            if status < 400:
                return payload, status
            error = payload.get("error")
            fixed = repair_body(attempt_body, ctx, error)
            if fixed is None or fixed == attempt_body:
                _trace(ctx, path.split("/")[-1], status, _err_code(payload) or f"http_{status}")
                code = str((error or {}).get("code") or f"http_{status}")
                param = str((error or {}).get("param") or "")
                message = str((error or {}).get("message") or f"{path} 返回 HTTP {status}")
                raise DriverError(
                    code,
                    f"{path.split('/')[-1]} 返回 HTTP {status}：{message[:120]}",
                    detail=_safe_detail(attempt_body, error, param),
                )
            attempt_body = fixed
        return last

    async def _post(
        self,
        client: Any,
        url: str,
        body: dict[str, Any],
        *,
        extra_headers: dict[str, str] | None = None,
        referer: str = "",
        allow_fail: bool = True,
    ) -> tuple[dict[str, Any], int]:
        headers = {
            "content-type": "application/json",
            "accept": "application/json",
            "origin": AUTH_HOST,
            "referer": referer or f"{AUTH_HOST}/",
            "user-agent": self.ua,
        }
        headers.update(datadog_headers())
        if extra_headers:
            headers.update({k: v for k, v in extra_headers.items() if v})
        try:
            response = await client.post(url, json=body, headers=headers)
        except Exception as exc:  # noqa: BLE001
            raise DriverError("network", f"{urlparse(url).path} 请求失败：{exc}") from exc

        payload: dict[str, Any] = {}
        text = response.text or ""
        if text.strip():
            try:
                parsed = json.loads(text)
                payload = parsed if isinstance(parsed, dict) else {"_data": parsed}
            except Exception:  # noqa: BLE001
                payload = {"_html": text[:600]}

        if response.status_code == 429:
            raise DriverError("rate_limited", "上游限流（429），请降低并发或更换代理")
        if response.status_code >= 500:
            raise DriverError("upstream_error", f"上游 {response.status_code}", detail=text[:300])
        if response.status_code >= 400 and not allow_fail:
            raise DriverError(f"http_{response.status_code}", f"{urlparse(url).path} 返回 HTTP {response.status_code}", detail=text[:300])

        payload.setdefault("_status", response.status_code)
        payload.setdefault("_location", response.headers.get("location") or "")
        return payload, response.status_code

    async def _submit_totp(
        self,
        client: Any,
        secret: str,
        ctx: dict[str, Any],
        sentinel: str,
        device_id: str,
        report: StepReporter,
    ) -> tuple[dict[str, Any], int]:
        """2FA：先 issue_challenge（force_fresh_challenge），再 verify。

        参考实现就是这么走的；少了 issue 这一步，部分账号会一直返回 mfa 页。
        """
        factor_type = "totp"
        factor_id = str(ctx.get("id") or "")
        headers = {**sentinel_headers(sentinel), "oai-device-id": device_id}
        mfa_referer = str(ctx.get("mfa_url") or f"{AUTH_HOST}/mfa")

        if factor_id:
            issue_body: dict[str, Any] = {
                "id": factor_id,
                "type": "totp",
                "force_fresh_challenge": False,
            }
            issue_payload, issue_status = await self._post(
                client,
                f"{AUTH_HOST}/api/accounts/mfa/issue_challenge",
                issue_body,
                extra_headers=headers,
                referer=mfa_referer,
            )
            if issue_status >= 400:
                await report("2FA", "warn", f"issue_challenge HTTP {issue_status}，直接尝试校验")

        last_payload: dict[str, Any] = {}
        last_status = 0
        for _offset, code in totp_candidates(secret, skew=1):
            ctx["code"] = code
            body: dict[str, Any] = {"code": code, "type": "totp"}
            if factor_id:
                body["id"] = factor_id
            try:
                payload, status = await self._post_adaptive(
                    client,
                    "/api/accounts/mfa/verify",
                    body,
                    ctx,
                    sentinel=sentinel,
                    device_id=device_id,
                    referer=mfa_referer,
                )
            except DriverError as exc:
                if exc.code != "missing_required_parameter":
                    raise
                payload, status = await self._post(
                    client,
                    f"{AUTH_HOST}/api/accounts/mfa/verify",
                    body,
                    extra_headers=headers,
                    referer=mfa_referer,
                )
            last_payload, last_status = payload, status
            if status < 400 and page_type(payload) not in PAGE_MFA:
                return payload, status
            await asyncio.sleep(0.4)
        return last_payload, last_status or 400

    # ------------------------------------------------------------------ #
    # 会话与 Codex 授权
    # ------------------------------------------------------------------ #

    async def _fetch_web_session(self, client: Any) -> dict[str, Any]:
        try:
            response = await client.get(
                "https://chatgpt.com/api/auth/session",
                headers={"accept": "application/json", "referer": "https://chatgpt.com/"},
            )
            if response.status_code == 200:
                data = response.json()
                if isinstance(data, dict):
                    return data
        except Exception:  # noqa: BLE001
            pass
        return {}

    async def _exchange_codex_tokens(
        self, client: Any, pkce: Pkce, code: str = ""
    ) -> tuple[dict[str, Any], list[str]]:
        warnings: list[str] = []
        if not code:
            url = build_authorize_url(pkce, getattr(self.settings, "oauth_extended", False))
            code = await self._authorize_code(client, url, pkce.state)
        if not code:
            warnings.append("未能静默取得授权码：refresh_token 缺失，文件只能用到 access_token 过期")
            return {}, warnings

        try:
            response = await client.post(
                TOKEN_URL,
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": REDIRECT_URI,
                    "client_id": CLIENT_ID,
                    "code_verifier": pkce.verifier,
                },
                headers={
                    "content-type": "application/x-www-form-urlencoded",
                    "accept": "application/json",
                    "origin": AUTH_HOST,
                    "referer": REDIRECT_URI,
                },
            )
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"token 交换请求失败：{exc}")
            return {}, warnings

        if response.status_code >= 400:
            raise DriverError(
                "token_exchange_failed",
                f"授权码换 token 失败（HTTP {response.status_code}）",
                detail=(response.text or "")[:400],
            )
        try:
            data = response.json()
        except Exception:  # noqa: BLE001
            raise DriverError("token_exchange_failed", "token 接口返回非 JSON")
        if not isinstance(data, dict) or not data.get("access_token"):
            raise DriverError("token_exchange_failed", "token 接口未返回 access_token")
        return data, warnings

    async def _authorize_code(self, client: Any, url: str, state: str) -> str:
        """带会话请求 authorize，捕获 302 到 redirect_uri 的 code。"""
        current = url
        for _ in range(12):
            try:
                response = await client.get(
                    current,
                    headers={
                        **self.headers,
                        "referer": "https://chatgpt.com/",
                        "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                    },
                )
            except Exception:  # noqa: BLE001
                return ""
            location = response.headers.get("location") or ""
            if not location:
                return ""
            if location.startswith(REDIRECT_URI):
                query = parse_qs(urlparse(location).query)
                if query.get("state", [""])[0] not in ("", state):
                    return ""
                return query.get("code", [""])[0]
            if location.startswith("http"):
                current = location
                continue
            return ""
        return ""

    # ------------------------------------------------------------------ #

    def _merge(self, web: dict[str, Any], tokens: dict[str, Any], warnings: list[str]) -> Session:
        access = str(tokens.get("access_token") or web.get("accessToken") or "")
        refresh = str(tokens.get("refresh_token") or web.get("refreshToken") or "")
        id_token = str(tokens.get("id_token") or web.get("idToken") or "")
        expires_at = ""
        claims: dict[str, Any] = {}
        if access:
            try:
                payload = decode_payload(access)
                claims = extract_claims(payload)
                expires_at = iso_from_epoch(payload.get("exp"))
            except ValueError:
                warnings.append("access_token 非 JWT，无法解析套餐与账号 ID")
        user = web.get("user") if isinstance(web.get("user"), dict) else {}
        account = web.get("account") if isinstance(web.get("account"), dict) else {}
        return Session(
            access_token=access,
            refresh_token=refresh,
            id_token=id_token,
            session_token=str(web.get("sessionToken") or web.get("session_token") or ""),
            email=str(user.get("email") or claims.get("email") or "").lower(),
            account_id=str(claims.get("account_id") or account.get("id") or ""),
            user_id=str(claims.get("user_id") or ""),
            plan_type=str(claims.get("plan_type") or account.get("planType") or "").lower(),
            expires_at=expires_at,
            driver=self.name,
            warnings=warnings,
            raw={"web_session_keys": sorted(web.keys()), "token_keys": sorted(tokens.keys())},
        )


SENSITIVE_KEYS = {"password", "code", "username", "access_token", "refresh_token", "id_token", "secret"}


def _safe_detail(body: dict[str, Any], error: Any, param: str = "") -> str:
    """上抛给前端的错误详情：绝不带密码/验证码/邮箱明文。"""
    shape = {
        key: ("<str>" if isinstance(value, str) else type(value).__name__)
        for key, value in (body or {}).items()
        if key not in SENSITIVE_KEYS
    }
    payload = {
        "param": param,
        "fields": sorted((body or {}).keys()),
        "values_present": shape,
        "error": {
            k: (error or {}).get(k)
            for k in ("code", "type", "param", "message")
            if isinstance(error, dict) and (error or {}).get(k)
        },
    }
    return json.dumps(payload, ensure_ascii=False)[:600]


def _trace(ctx: dict[str, Any], step: str, status: int, note: str = "") -> None:
    """把每次请求的结果记进 ctx，失败时随 DriverError.detail 一起上抛。"""
    bucket = ctx.setdefault("attempts", [])
    if len(bucket) < 16:
        bucket.append({"step": step, "status": status, "page": note})


def _err_code(payload: dict[str, Any]) -> str:
    error = payload.get("error")
    if isinstance(error, dict):
        return str(error.get("code") or "")
    return ""


def _err_text(payload: dict[str, Any]) -> str:
    error = payload.get("error")
    if isinstance(error, dict):
        return str(error.get("message") or error.get("code") or "")
    return json.dumps(payload, ensure_ascii=False)[:200]
