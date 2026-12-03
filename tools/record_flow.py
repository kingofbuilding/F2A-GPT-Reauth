"""录一次「真人登录」的完整请求序列，用来对齐协议实现。

为什么需要它：同一批账号在别的站点能纯协议登录，在我们这里被要求邮箱验证码，
差异只可能来自请求序列/设备标识/出口。与其猜，不如让你在真实 Chrome 里登一次，
我们把浏览器实际发出的每个请求（端点、顺序、page.type）录下来，逐条对齐。

用法：
    python tools/record_flow.py                 # 附着 9222，打开登录页
    # 在窗口里正常登录（密码 + 2FA 都照常输）
    # 完成后脚本自动停止，输出 out/flow-trace.json

录到的内容已脱敏：邮箱/密码/验证码/token 只保留字段名。
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import pathlib
import sys
import time
from typing import Any

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from app.browser_launcher import cdp_alive, ensure_chrome  # noqa: E402
from app.config import SETTINGS  # noqa: E402

WATCH_HOSTS = ("auth.openai.com", "chatgpt.com")
SECRET_KEYS = {"password", "code", "username", "access_token", "refresh_token", "id_token", "login_verifier"}
STOP_MARK = "localhost:1455"


def _redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: ("<redacted>" if key in SECRET_KEYS else _redact(item))
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact(item) for item in value]
    return value


def _body_shape(raw: str | None) -> Any:
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except Exception:  # noqa: BLE001
        return {"_raw_len": len(raw)}
    return _redact(data)


async def main() -> int:
    parser = argparse.ArgumentParser(description="录制真实浏览器的登录请求序列")
    parser.add_argument("--cdp", default=SETTINGS.browser_cdp or "http://127.0.0.1:9222")
    parser.add_argument("--out", default="./out/flow-trace.json")
    parser.add_argument("--wait", type=int, default=600)
    args = parser.parse_args()

    profile = str(getattr(SETTINGS, "chrome_profile", "") or (SETTINGS.data_dir / "chrome-profile"))
    ok, how = await asyncio.to_thread(ensure_chrome, args.cdp, profile)
    if not ok or not cdp_alive(args.cdp):
        raise SystemExit(f"浏览器不可用：{how}")

    try:
        from playwright.async_api import async_playwright  # noqa: PLC0415
    except ImportError:
        raise SystemExit("需要 playwright：pip install playwright")

    events: list[dict[str, Any]] = []
    started = time.time()

    async with async_playwright() as pw:
        browser = await pw.chromium.connect_over_cdp(args.cdp)
        context = browser.contexts[0] if browser.contexts else await browser.new_context()
        page = await context.new_page()

        def on_request(request: Any) -> None:
            url = request.url
            if not any(host in url for host in WATCH_HOSTS):
                return
            path = url.split("?")[0]
            entry: dict[str, Any] = {
                "t": round(time.time() - started, 2),
                "method": request.method,
                "url": path,
                "query_keys": sorted(
                    part.split("=")[0] for part in url.split("?")[1].split("&") if "=" in part
                )
                if "?" in url
                else [],
                "body": _body_shape(request.post_data),
                "status": None,
                "page_type": None,
            }
            events.append(entry)
            request._trace_entry = entry  # type: ignore[attr-defined]

        async def on_response(response: Any) -> None:
            entry = getattr(response.request, "_trace_entry", None)
            if entry is None:
                return
            entry["status"] = response.status
            ctype = response.headers.get("content-type", "")
            if "json" in ctype:
                try:
                    data = await response.json()
                except Exception:  # noqa: BLE001
                    data = None
                if isinstance(data, dict):
                    page_info = data.get("page")
                    if isinstance(page_info, dict):
                        entry["page_type"] = page_info.get("type")
                    if data.get("continue_url"):
                        entry["continue_to"] = str(data["continue_url"]).split("?")[0]
                    if data.get("error"):
                        err = data["error"]
                        entry["error"] = err.get("code") if isinstance(err, dict) else str(err)[:60]

        page.on("request", on_request)
        page.on("response", lambda r: asyncio.create_task(on_response(r)))

        print(f"打开 {SETTINGS.browser_cdp} 的登录页，请在窗口里完成登录（含 2FA）…")
        await page.goto("https://chatgpt.com/auth/login", wait_until="domcontentloaded", timeout=90_000)

        deadline = time.time() + args.wait
        while time.time() < deadline:
            await asyncio.sleep(1)
            if any(STOP_MARK in e.get("url", "") for e in events):
                break
            if any("chatgpt.com" in p.url and "/auth/callback" in p.url for p in context.pages):
                break

        with contextlib.suppress(Exception):
            await page.close()

    out_path = pathlib.Path(args.out).expanduser()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps({"started": started, "events": events}, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"\n共 {len(events)} 条请求，已写入 {out_path}")
    for entry in events:
        if "/api/accounts/" in entry["url"] or "/api/auth/" in entry["url"]:
            print(
                f"  {entry['t']:>6.1f}s {entry['method']:<4} {entry['url']:<52} "
                f"{entry['status']} page={entry['page_type'] or '-'}"
                + (f" err={entry['error']}" if entry.get("error") else "")
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
