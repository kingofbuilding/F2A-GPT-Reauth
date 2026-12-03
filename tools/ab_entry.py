"""入口 A/B：两条登录入口对同一账号分别走一遍，看谁会触发邮箱验证码。

A) 经过 chatgpt.com 的 NextAuth 入口（signin/openai）→ 本项目默认
B) 直接打 auth.openai.com/oauth/authorize（参考实现的做法），
   拿不到 login_session 时再试 /api/oauth/oauth2/auth

只打印页面类型与状态码，不回显密码。

    python tools/ab_entry.py --line "邮箱----密码----2FA"
"""

from __future__ import annotations

import argparse
import asyncio
import pathlib
import sys
from typing import Any
from urllib.parse import urlencode

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from app.account_parser import ParseError, parse_line  # noqa: E402
from app.config import SETTINGS  # noqa: E402
from app.device import get_device_id, mode_of  # noqa: E402
from app.drivers.openai_protocol import (  # noqa: E402
    AUTH_HOST,
    CLIENT_ID,
    ORIGINATOR,
    SCOPES,
    ProtocolDriver,
    build_authorize_url,
    page_type,
)
from app.drivers.sentinel import fetch_sentinel_token, sentinel_headers  # noqa: E402
from app.drivers.transport import open_client  # noqa: E402
from app.pkce import REDIRECT_URI, Pkce  # noqa: E402


async def submit_continue(client: Any, driver: ProtocolDriver, email: str, did: str) -> tuple[str, int, str]:
    sentinel = await fetch_sentinel_token(client, did, "authorize_continue")
    payload, status = await driver._post_adaptive(
        client,
        "/api/accounts/authorize/continue",
        {"username": {"value": email, "kind": "email"}},
        {"username": email},
        sentinel=sentinel,
        device_id=did,
        referer=f"{AUTH_HOST}/log-in",
    )
    return page_type(payload) or "-", status, str(payload.get("continue_url") or "")


async def try_password(client: Any, driver: ProtocolDriver, password: str, did: str) -> tuple[str, int]:
    sentinel = await fetch_sentinel_token(client, did, "password_verify")
    try:
        payload, status = await driver._post_adaptive(
            client,
            "/api/accounts/password/verify",
            {"password": password},
            {"username": "", "password": password},
            sentinel=sentinel,
            device_id=did,
            referer=f"{AUTH_HOST}/log-in/password",
        )
    except Exception as exc:  # noqa: BLE001
        return f"error:{getattr(exc, 'code', type(exc).__name__)}", 0
    return page_type(payload) or "-", status, str(payload.get("continue_url") or "")


async def variant_a(email: str, password: str, did: str) -> None:
    driver = ProtocolDriver(SETTINGS)
    async with open_client(
        SETTINGS, headers={**driver.headers}, impersonate=driver.profile["impersonate"]
    ) as client:
        for domain in (".openai.com", ".auth.openai.com", ".chatgpt.com"):
            client.set_cookie("oai-did", did, domain=domain)

        auth_url = await driver._signin_entry(client, email, did)
        landing = await driver._warm(client, auth_url)
        page, status, next_url = await submit_continue(client, driver, email, did)
        print(f"[A chatgpt-signin] landing={str(landing.get('url','')).split('?')[0]} continue={status} page={page}")
        if page in {"login_password", "password"}:
            await driver._walk(client, next_url or f"{AUTH_HOST}/log-in/password")
            nxt, st = await try_password(client, driver, password, did)
            print(f"[A chatgpt-signin] password={st} page={nxt}")


async def variant_b(email: str, password: str, did: str) -> None:
    driver = ProtocolDriver(SETTINGS)
    pkce = Pkce.create()
    async with open_client(
        SETTINGS, headers={**driver.headers}, impersonate=driver.profile["impersonate"]
    ) as client:
        for domain in (".openai.com", ".auth.openai.com", ".chatgpt.com"):
            client.set_cookie("oai-did", did, domain=domain)

        url = build_authorize_url(pkce)
        try:
            response = await client.get(url, headers={**driver.headers, "referer": "https://chatgpt.com/"}, follow_redirects=True)
            final = str(response.url)
        except Exception as exc:  # noqa: BLE001
            print(f"[B direct-authorize] 请求失败 {exc}")
            return

        cookie_names = sorted({getattr(c, "name", str(c)) for c in client.cookies.jar})
        print(f"[B direct-authorize] landing={final.split('?')[0]} login_session={'login_session' in cookie_names}")

        if "login_session" not in cookie_names:
            params = {
                "client_id": CLIENT_ID,
                "redirect_uri": REDIRECT_URI,
                "response_type": "code",
                "scope": SCOPES,
                "code_challenge": pkce.challenge,
                "code_challenge_method": "S256",
                "state": pkce.state,
                "originator": ORIGINATOR,
            }
            try:
                r2 = await client.get(
                    f"{AUTH_HOST}/api/oauth/oauth2/auth?{urlencode(params)}",
                    headers={**driver.headers, "referer": "https://chatgpt.com/"},
                    follow_redirects=True,
                )
                print(f"[B direct-authorize] oauth2/auth={r2.status_code} url={str(r2.url).split('?')[0]}")
            except Exception as exc:  # noqa: BLE001
                print(f"[B direct-authorize] oauth2/auth 失败 {exc}")

        page, status, next_url = await submit_continue(client, driver, email, did)
        print(f"[B direct-authorize] continue={status} page={page} next={next_url[:52]}")
        if page in {"login_password", "password"}:
            await driver._walk(client, next_url or f"{AUTH_HOST}/log-in/password")
            nxt, st = await try_password(client, driver, password, did)
            print(f"[B direct-authorize] password={st} page={nxt}")


async def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--line", required=True, help="邮箱----密码----2FA")
    parser.add_argument("--order", default="ab", help="执行顺序，可只跑一条：a / b / ab")
    args = parser.parse_args()

    try:
        account = parse_line(args.line, 1)
    except ParseError as exc:
        raise SystemExit(f"解析失败：{exc.message}")

    did = get_device_id(SETTINGS.data_dir, account.email, mode_of())
    print(f"账号={account.email}  did={did[:8]}…  proxy={SETTINGS.proxy_url or '直连'}\n")

    for step in args.order.lower():
        if step == "a":
            await variant_a(account.email, account.password, did)
        elif step == "b":
            await variant_b(account.email, account.password, did)
        await asyncio.sleep(2)
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
