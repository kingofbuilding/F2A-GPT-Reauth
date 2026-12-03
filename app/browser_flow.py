"""浏览器流程决策：根据当前页面状态决定下一步动作。

抽成纯函数有两个好处：可单测（不需要真浏览器），且浏览器驱动与
CDP 换 token 工具共用同一套判断，不会各自维护一份 if-else。
"""

from __future__ import annotations

EMAIL_SELECTORS = (
    "input#email-input",
    "input[name='email']",
    "input[type='email']",
    "input[autocomplete='username']",
)
PASSWORD_SELECTORS = (
    "input#password",
    "input[name='password']",
    "input[type='password']",
)
CODE_SELECTORS = (
    "input#code",
    "input[name='code']",
    "input[autocomplete='one-time-code']",
    "input[inputmode='numeric']",
)
SUBMIT_SELECTORS = (
    "button[type='submit']",
    "button:has-text('Continue')",
    "button:has-text('Log in')",
    "button:has-text('Verify')",
    "button:has-text('继续')",
    "button:has-text('登录')",
    "button:has-text('验证')",
)

ACTIONS = (
    "done",
    "wait_challenge",
    "fill_code",
    "fill_password",
    "fill_email",
    "consent",
    "email_otp",
    "blocked_phone",
    "wait",
)


def next_action(
    url: str,
    title: str = "",
    *,
    has_email: bool = False,
    has_password: bool = False,
    has_code: bool = False,
    has_consent: bool = False,
) -> str:
    """返回 ACTIONS 之一。顺序即优先级：验证码 > 密码 > 邮箱 > 同意 > 其它。"""
    url_low = str(url or "").lower()
    title_low = str(title or "").lower()

    if "localhost:1455" in url_low or "/auth/callback" in url_low:
        return "done"
    if "just a moment" in title_low or "challenge-platform" in url_low:
        return "wait_challenge"
    if "add-phone" in url_low or "phone-verification" in url_low:
        return "blocked_phone"
    if has_code:
        return "fill_code"
    if has_password:
        return "fill_password"
    if has_email:
        return "fill_email"
    if has_consent or "consent" in url_low or "sign-in-with-chatgpt" in url_low:
        return "consent"
    if "email-verification" in url_low or "email-otp" in url_low:
        return "email_otp"
    return "wait"


# --------------------------------------------------------------------------- #
# 浏览器侧动作（依赖 playwright 的 page 对象，但只当作 duck-type 用）
# --------------------------------------------------------------------------- #

import asyncio  # noqa: E402
import time  # noqa: E402
from typing import Any  # noqa: E402


async def visible(page: Any, selectors: tuple[str, ...]) -> Any:
    for selector in selectors:
        try:
            locator = page.locator(selector).first
            if await locator.count() and await locator.is_visible():
                return locator
        except Exception:  # noqa: BLE001
            continue
    return None


async def fill(locator: Any, value: str) -> bool:
    """填表：React 受控组件对瞬时输入不友好，慢一点 + 填完等一帧再提交。"""
    if locator is None:
        return False
    try:
        await locator.click(timeout=3_000)
        await locator.fill("")
        await locator.type(value, delay=25)
        await asyncio.sleep(0.25)
        return True
    except Exception:  # noqa: BLE001
        return False


async def settle(page: Any, seconds: float = 1.6) -> None:
    """提交后等页面真正切走。

    以前是固定 sleep，纯浪费；现在盯着 URL：一旦变了就立刻返回，
    只有页面不动时才等到 seconds 上限（最多仍要等这么久）。
    """
    before = ""
    try:
        before = page.url
    except Exception:  # noqa: BLE001
        pass
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            if page.url != before:
                await asyncio.sleep(0.15)
                return
        except Exception:  # noqa: BLE001
            break
        await asyncio.sleep(0.08)
    await asyncio.sleep(0.2)


async def submit(page: Any) -> None:
    await asyncio.sleep(0.15)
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


async def drive(
    page: Any,
    email: str,
    password: str,
    secret: str,
    captured: dict[str, str],
    wait: int,
    say: Any = None,
    mail: Any = None,
) -> None:
    """自动填表直到抓到回调 code。

    say(text) 用于进度输出；mail.wait_for_code(since, timeout) 用于邮箱验证码。
    """
    from .totp import totp_candidates  # 局部导入，避免循环依赖

    async def log(text: str) -> None:
        if say is None:
            return
        result = say(text)
        if asyncio.iscoroutine(result):
            await result

    deadline = time.monotonic() + wait
    done: set[str] = set()

    while time.monotonic() < deadline and not captured.get("code"):
        try:
            title = await page.title()
        except Exception:  # noqa: BLE001
            title = ""
        url = page.url

        email_box = await visible(page, EMAIL_SELECTORS)
        password_box = await visible(page, PASSWORD_SELECTORS)
        code_box = await visible(page, CODE_SELECTORS)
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
                await log("遇到 Cloudflare 挑战，等待自动通过")
            await asyncio.sleep(2)
            continue
        if action == "blocked_phone":
            raise RuntimeError("该账号被要求绑定手机号，浏览器这条路也过不去")
        if action == "consent":
            if key not in done:
                done.add(key)
                await log("同意授权 点击继续")
                await submit(page)
            await asyncio.sleep(1.5)
            continue

        if action == "fill_email" and email:
            if key in done:
                await asyncio.sleep(1)
                continue
            done.add(key)
            await log("填写邮箱")
            if await fill(email_box, email):
                await submit(page)
                await settle(page)
            await asyncio.sleep(0.3)
            continue

        if action == "fill_password" and password:
            if key in done:
                await asyncio.sleep(1)
                continue
            done.add(key)
            await log("填写密码")
            if await fill(password_box, password):
                await submit(page)
                await settle(page)
            await asyncio.sleep(0.3)
            continue

        if action == "fill_code" and secret:
            code = ""
            for _offset, candidate in totp_candidates(secret, skew=1):
                if candidate not in done:
                    code = candidate
                    break
            if not code:
                await asyncio.sleep(2)
                continue
            done.add(code)
            await log("填写 2FA 动态码")
            if await fill(code_box, code):
                await submit(page)
                await settle(page, 2.8)
            await asyncio.sleep(0.3)
            continue

        if action == "email_otp":
            if mail is None:
                await log("要求邮箱验证码但未配置 IMAP，等待人工输入")
                await asyncio.sleep(3)
                continue
            if "otp" in done:
                await asyncio.sleep(3)
                continue
            done.add("otp")
            await log("邮箱验证码 收信中")
            since = time.time()
            code = await asyncio.to_thread(mail.wait_for_code, since, 120.0)
            if not code:
                await log("没收到验证码邮件，等待人工输入")
                await asyncio.sleep(3)
                continue
            if await fill(code_box, code):
                await log("邮箱验证码 已填入")
                await submit(page)
            await asyncio.sleep(2)
            continue

        await asyncio.sleep(1)
