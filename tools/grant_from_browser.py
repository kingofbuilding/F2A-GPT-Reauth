"""借真实 Chrome 换 token —— 可自动填邮箱 / 密码 / 2FA，不需要你手算动态码。

两种用法：

  A) 全自动（推荐）：把账号行交给它，表单全部自动填
     python tools/grant_from_browser.py --line "邮箱----密码----2FA" --format all --out ./out

  B) 只做最后一步：你自己在窗口里登好，它只负责 PKCE 换 token
     python tools/grant_from_browser.py --out ./out

为什么用 CDP 附着而不是 Playwright 新开浏览器：
  实测 headless + 全新 profile 打开 auth.openai.com 会被 Cloudflare 拦成
  "Just a moment..."；附着到你真实 Chrome（真 profile、真指纹、真 cookie）
  则直接进 /log-in。Playwright 在这里只当遥控器，不做指纹伪装。

凭证只用于内存填表，不写文件、不进日志。
"""

from __future__ import annotations

import argparse
import asyncio
import pathlib
import sys
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

import httpx  # noqa: E402

from app.account_parser import Account, ParseError, parse_line  # noqa: E402
from app.browser_flow import (  # noqa: E402
    CODE_SELECTORS,
    EMAIL_SELECTORS,
    PASSWORD_SELECTORS,
    SUBMIT_SELECTORS,
    next_action,
)
from app.config import SETTINGS  # noqa: E402
from app.drivers.openai_protocol import AUTH_HOST, CLIENT_ID, build_authorize_url  # noqa: E402
from app.exporter import account_filename, write_json  # noqa: E402
from app.jwtutil import decode_payload, extract_claims, iso_from_epoch  # noqa: E402
from app.mailbox import ImapCodeFetcher, MailConfig  # noqa: E402
from app.pkce import REDIRECT_URI, Pkce  # noqa: E402
from app.session_formats import FORMATS, build_all, build_sub2api_document  # noqa: E402
from app.totp import totp_candidates  # noqa: E402


def _formats(raw: str) -> list[str]:
    text = (raw or "all").strip().lower()
    if text in {"all", "*"}:
        return list(FORMATS)
    return [x.strip() for x in text.split(",") if x.strip() in FORMATS] or list(FORMATS)


async def _visible(page: Any, selectors: tuple[str, ...]) -> Any:
    for selector in selectors:
        try:
            locator = page.locator(selector).first
            if await locator.count() and await locator.is_visible():
                return locator
        except Exception:  # noqa: BLE001
            continue
    return None


async def _fill(locator: Any, value: str) -> bool:
    if locator is None:
        return False
    try:
        await locator.click(timeout=3_000)
        await locator.fill("")
        await locator.type(value, delay=30)
        return True
    except Exception:  # noqa: BLE001
        return False


async def _submit(page: Any) -> None:
    for selector in SUBMIT_SELECTORS:
        try:
            button = page.locator(selector).first
            if await button.count() and await button.is_visible():
                await button.click(timeout=3_000)
                return
        except Exception:  # noqa: BLE001
            continue
    try:
        await page.keyboard.press("Enter")
    except Exception:  # noqa: BLE001
        pass


async def exchange_code(code: str, verifier: str) -> dict[str, Any]:
    kwargs: dict[str, Any] = {"timeout": 60.0}
    if SETTINGS.proxy_url:
        kwargs["proxy"] = SETTINGS.proxy_url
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
    if response.status_code >= 400:
        raise SystemExit(f"换 token 失败 HTTP {response.status_code}: {response.text[:300]}")
    data = response.json()
    if not isinstance(data, dict) or not data.get("access_token"):
        raise SystemExit("换 token 返回里没有 access_token")
    return data


async def drive(page: Any, account: Account | None, captured: dict[str, str], wait: int) -> None:
    """自动填邮箱/密码/2FA，直到抓到回调 code 或超时。"""
    deadline = time.monotonic() + wait
    done: set[str] = set()

    while time.monotonic() < deadline and not captured.get("code"):
        try:
            title = await page.title()
        except Exception:  # noqa: BLE001
            title = ""
        url = page.url

        email_box = await _visible(page, EMAIL_SELECTORS)
        password_box = await _visible(page, PASSWORD_SELECTORS)
        code_box = await _visible(page, CODE_SELECTORS)
        has_consent = False
        try:
            has_consent = await page.locator("button:has-text('Allow'), button:has-text('Authorize')").first.is_visible()
        except Exception:  # noqa: BLE001
            has_consent = False

        action = next_action(
            url,
            title,
            has_email=email_box is not None,
            has_password=password_box is not None,
            has_code=code_box is not None,
            has_consent=has_consent,
        )
        key = f"{url.split('?')[0]}#{action}"

        if action == "done":
            return
        if action == "wait_challenge":
            if key not in done:
                done.add(key)
                print("遇到 Cloudflare 挑战，等待它自动通过（若长期不动，在有头窗口里点一下）")
            await asyncio.sleep(2)
            continue
        if action == "blocked_phone":
            raise SystemExit("该账号被要求绑定手机号，浏览器这条路也过不去")
        if action == "consent":
            if key not in done:
                done.add(key)
                print("同意授权页 → 点击继续")
                await _submit(page)
            await asyncio.sleep(1.5)
            continue

        if action == "fill_email" and account is not None:
            if key in done:
                await asyncio.sleep(1)
                continue
            done.add(key)
            print(f"填写邮箱：{account.email}")
            if await _fill(email_box, account.email):
                await _submit(page)
            await asyncio.sleep(2)
            continue

        if action == "fill_password" and account is not None:
            if key in done:
                await asyncio.sleep(1)
                continue
            done.add(key)
            print("填写密码：***")
            if await _fill(password_box, account.password):
                await _submit(page)
            await asyncio.sleep(2)
            continue

        if action == "fill_code" and account is not None:
            # 同一个码不重复提交；失败就换下一个时间窗
            code = ""
            for _offset, candidate in totp_candidates(account.secret, skew=1):
                if candidate not in done:
                    code = candidate
                    break
            if not code:
                await asyncio.sleep(2)
                continue
            done.add(code)
            print(f"填写 2FA 动态码：{code}")
            if await _fill(code_box, code):
                await _submit(page)
            await asyncio.sleep(2)
            continue

        if action == "email_otp":
            if not SETTINGS.imap_host:
                print("页面要求邮箱验证码，未配 REAUTH_IMAP_*；请在窗口里手动输入，脚本继续等")
                await asyncio.sleep(3)
                continue
            if "otp" in done:
                await asyncio.sleep(3)
                continue
            done.add("otp")
            print("页面要求邮箱验证码 → 触发发信并收信")
            since = time.time()
            fetcher = ImapCodeFetcher(
                MailConfig(
                    host=SETTINGS.imap_host,
                    port=SETTINGS.imap_port,
                    user=SETTINGS.imap_user,
                    password=SETTINGS.imap_password,
                )
            )
            code = await asyncio.to_thread(fetcher.wait_for_code, since, 120.0)
            if not code:
                print("没收到验证码邮件，改为等待人工输入")
                await asyncio.sleep(3)
                continue
            if await _fill(code_box, code):
                print("已填入邮箱验证码")
                await _submit(page)
            await asyncio.sleep(2)
            continue

        await asyncio.sleep(1)


async def main() -> int:
    parser = argparse.ArgumentParser(description="从真实 Chrome 取 Codex token（可自动填 2FA）")
    parser.add_argument("--cdp", default="http://127.0.0.1:9222", help="Chrome 调试地址")
    parser.add_argument("--line", default="", help="账号行：邮箱----密码----2FA（给了就全自动）")
    parser.add_argument("--email", default="")
    parser.add_argument("--password", default="")
    parser.add_argument("--secret", default="", help="2FA base32 密钥或 otpauth 链接")
    parser.add_argument("--out", default="./out")
    parser.add_argument("--format", default="all")
    parser.add_argument("--wait", type=int, default=300)
    args = parser.parse_args()

    account: Account | None = None
    if args.line:
        try:
            account = parse_line(args.line, 1)
        except ParseError as exc:
            raise SystemExit(f"账号行解析失败：{exc.message}")
    elif args.email and args.secret:
        account = Account(line_no=1, raw="", email=args.email.strip().lower(), password=args.password, secret=args.secret)

    try:
        from playwright.async_api import async_playwright  # noqa: PLC0415
    except ImportError:
        raise SystemExit("需要 playwright：pip install playwright（不需要下载浏览器，走 CDP 附着）")

    pkce = Pkce.create()
    authorize_url = build_authorize_url(pkce)
    captured: dict[str, str] = {}

    async with async_playwright() as pw:
        try:
            browser = await pw.chromium.connect_over_cdp(args.cdp)
        except Exception as exc:  # noqa: BLE001
            raise SystemExit(
                f"连不上 {args.cdp}：{exc}\n"
                "请先起 Chrome：chrome.exe --remote-debugging-port=9222 "
                '--user-data-dir="%LOCALAPPDATA%\\chrome-cdp-profile"'
            ) from exc

        context = browser.contexts[0] if browser.contexts else await browser.new_context()
        page = None
        for candidate in context.pages:
            if "auth.openai.com" in candidate.url:
                page = candidate
                break
        if page is None:
            page = await context.new_page()

        def on_request(request: Any) -> None:
            if request.url.startswith(REDIRECT_URI) and "code=" in request.url:
                query = parse_qs(urlparse(request.url).query)
                captured["code"] = query.get("code", [""])[0]
                captured["state"] = query.get("state", [""])[0]

        context.on("request", on_request)
        page.on("request", on_request)
        if "auth.openai.com" not in page.url:
            print(f"打开授权页：{authorize_url.split('?')[0]}")
            try:
                await page.goto(authorize_url, wait_until="domcontentloaded", timeout=90_000)
            except Exception as exc:  # noqa: BLE001
                # 已有登录态时服务端会直接 302 到 localhost:1455，goto 会以 ERR_ABORTED 结束
                if captured.get("code"):
                    print("授权页直接回调，已捕获 code（浏览器里已有有效会话）")
                else:
                    raise SystemExit(f"打开授权页失败：{type(exc).__name__}")

        if account is None:
            print(f"未提供账号行：等你手动登录，最多等 {args.wait}s")
        await drive(page, account, captured, args.wait)

        if not captured.get("code"):
            raise SystemExit(f"等了 {args.wait}s 没拿到授权码；可加大 --wait，或检查是否停在验证码/同意页")

        if captured.get("state") and captured["state"] != pkce.state:
            raise SystemExit("state 不匹配，重跑一次")

        web: dict[str, Any] = {}
        try:
            response = await context.request.get("https://chatgpt.com/api/auth/session")
            if response.ok:
                web = await response.json()
        except Exception:  # noqa: BLE001
            web = {}

    tokens = await exchange_code(captured["code"], pkce.verifier)
    access = str(tokens.get("access_token") or "")
    claims: dict[str, Any] = {}
    if access:
        try:
            payload = decode_payload(access)
            claims = extract_claims(payload)
        except ValueError:
            pass

    user = web.get("user") if isinstance(web.get("user"), dict) else {}
    email = str(user.get("email") or claims.get("email") or (account.email if account else "")).lower()
    item, payloads = build_all(
        {
            "access_token": access,
            "id_token": tokens.get("id_token") or "",
            "refresh_token": tokens.get("refresh_token") or "",
            "session_token": web.get("sessionToken") or "",
            "email": email,
            "account_id": claims.get("account_id") or "",
            "plan_type": claims.get("plan_type") or "",
        },
        email,
    )

    out_dir = pathlib.Path(args.out).expanduser()
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for fmt in _formats(args.format):
        data = payloads[fmt]
        if fmt == "sub2api":
            data = build_sub2api_document([item])
        written.append(write_json(out_dir / account_filename(item["email"] or "account", fmt), data))

    print("\n账号 :", item["email"] or "(未知)")
    print("套餐 :", item["plan_type"] or "unknown")
    print("过期 :", item["expires_at"] or "unknown")
    print("RT   :", "有（可长期刷新）" if item["refresh_token"] else "无（数小时后失效）")
    for path in written:
        print("  ->", path)
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
