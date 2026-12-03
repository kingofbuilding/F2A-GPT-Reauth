"""探测 authorize/continue 的 username 对象形状（接口已从 string 改成 object）。

    python tools/diagnose_username.py
"""

from __future__ import annotations

import asyncio
import json
import pathlib
import sys
import uuid

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

import httpx  # noqa: E402

from app.config import SETTINGS  # noqa: E402
from app.drivers.openai_protocol import AUTH_HOST, BASE_HEADERS, ProtocolDriver  # noqa: E402
from app.drivers.sentinel import fetch_sentinel_token, new_device_id, sentinel_headers  # noqa: E402

EMAIL = f"probe-{uuid.uuid4().hex[:10]}@example.com"
ENDPOINT = f"{AUTH_HOST}/api/accounts/authorize/continue"


async def main() -> int:
    print(f"proxy={SETTINGS.proxy_url or '直连'}  probe={EMAIL}\n")
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(40.0, connect=20.0),
        proxy=SETTINGS.proxy_url or None,
        follow_redirects=False,
        headers={**BASE_HEADERS, "origin": "https://chatgpt.com", "referer": "https://chatgpt.com/"},
    ) as client:
        driver = ProtocolDriver(SETTINGS)
        device_id = new_device_id()
        client.cookies.set("oai-did", device_id, domain=".openai.com")
        client.cookies.set("oai-did", device_id, domain=".chatgpt.com")
        await driver._warm(client, await driver._signin_entry(client, EMAIL, device_id))
        sentinel = await fetch_sentinel_token(client, device_id, "authorize_continue")
        print(f"sentinel len={len(sentinel)}\n")

        shapes = [
            ("object{value,kind}", {"username": {"value": EMAIL, "kind": "email"}, "screen_hint": "login"}),
            ("object{email}", {"username": {"email": EMAIL}, "screen_hint": "login"}),
            ("object{address,type}", {"username": {"address": EMAIL, "type": "email"}, "screen_hint": "login"}),
            ("object{value}", {"username": {"value": EMAIL}, "screen_hint": "login"}),
            ("object{value,kind}+no hint", {"username": {"value": EMAIL, "kind": "email"}}),
        ]
        for tag, body in shapes:
            headers = {
                "content-type": "application/json",
                "accept": "application/json",
                "oai-device-id": device_id,
                "referer": f"{AUTH_HOST}/log-in",
            }
            headers.update(sentinel_headers(sentinel))
            try:
                r = await client.post(ENDPOINT, json=body, headers=headers)
                body_text = r.text or ""
                try:
                    parsed = json.loads(body_text)
                    if isinstance(parsed, dict) and parsed.get("page"):
                        page = parsed["page"]
                        page_type = page.get("type") if isinstance(page, dict) else ""
                        summary = f"page.type={page_type} continue_url={str(parsed.get('continue_url',''))[:70]}"
                    else:
                        summary = json.dumps(parsed, ensure_ascii=False)[:300]
                except Exception:  # noqa: BLE001
                    summary = body_text[:200].replace("\n", " ")
                print(f"[{tag:26s}] HTTP {r.status_code} loc={r.headers.get('location','')[:40]} {summary}")
            except Exception as exc:  # noqa: BLE001
                print(f"[{tag:26s}] FAIL {type(exc).__name__}: {exc}")
            await asyncio.sleep(1.5)
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
