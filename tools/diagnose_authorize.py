"""诊断 /api/accounts/authorize/continue 的 400：逐个变量试，打印真实响应体。

只用一个不存在的测试邮箱，不涉及任何真实账号。

    python tools/diagnose_authorize.py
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
from app.drivers.openai_protocol import AUTH_HOST, BASE_HEADERS, ProtocolDriver, build_authorize_url  # noqa: E402
from app.drivers.sentinel import fetch_sentinel_token, new_device_id, sentinel_headers  # noqa: E402
from app.pkce import Pkce  # noqa: E402

PROBE_EMAIL = f"probe-{uuid.uuid4().hex[:10]}@example.com"
ENDPOINT = f"{AUTH_HOST}/api/accounts/authorize/continue"


def show(tag: str, response: httpx.Response) -> None:
    body = response.text or ""
    try:
        parsed = json.loads(body)
        body = json.dumps(parsed, ensure_ascii=False)[:400]
    except Exception:  # noqa: BLE001
        body = body[:260].replace("\n", " ")
    print(f"  [{tag}] HTTP {response.status_code}  {body}")


async def main() -> int:
    print(f"proxy  : {SETTINGS.proxy_url or '(直连)'}")
    print(f"probe  : {PROBE_EMAIL}\n")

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

        auth_url = await driver._signin_entry(client, PROBE_EMAIL, device_id)
        page = await driver._warm(client, auth_url)
        print(f"入口   : {auth_url.split('?')[0]}")
        print(f"落地   : {page}")
        print(f"cookie : {sorted(c.name for c in client.cookies.jar)}")
        landmark = httpx.URL(str(page.get("url", "")))
        print(f"state  : {landmark.params.get('state', '(none)')[:12]}…\n")

        sentinel = await fetch_sentinel_token(client, device_id, "authorize_continue")
        print(f"sentinel: {'len=' + str(len(sentinel)) if sentinel else '空'}\n")

        base_body = {"username": PROBE_EMAIL, "screen_hint": "login"}
        minimal = {"username": PROBE_EMAIL}

        variants: list[tuple[str, dict, dict]] = [
            ("当前实现: body+screen_hint, 仅sentinel", base_body, {**sentinel_headers(sentinel)}),
            ("仅 username, 仅sentinel", minimal, {**sentinel_headers(sentinel)}),
            (
                "body+oai-device-id 头",
                base_body,
                {**sentinel_headers(sentinel), "oai-device-id": device_id},
            ),
            (
                "accept: application/json + device-id",
                base_body,
                {
                    **sentinel_headers(sentinel),
                    "oai-device-id": device_id,
                    "accept": "application/json",
                    "sec-fetch-site": "same-origin",
                    "sec-fetch-mode": "cors",
                    "sec-fetch-dest": "empty",
                },
            ),
            (
                "带 state 字段",
                {**base_body, "state": landmark.params.get("state", "")},
                {**sentinel_headers(sentinel), "oai-device-id": device_id, "accept": "application/json"},
            ),
            (
                "无 sentinel（对照）",
                base_body,
                {"oai-device-id": device_id, "accept": "application/json"},
            ),
        ]

        for index, (tag, body, extra) in enumerate(variants, start=1):
            headers = {
                "content-type": "application/json",
                "accept": "text/html,application/xhtml+xml",
                "origin": AUTH_HOST,
                "referer": str(page.get("url") or f"{AUTH_HOST}/log-in"),
            }
            headers.update(extra)
            try:
                response = await client.post(ENDPOINT, json=body, headers=headers)
                show(f"{index} {tag}", response)
            except Exception as exc:  # noqa: BLE001
                print(f"  [{index} {tag}] FAIL {type(exc).__name__}: {exc}")

        print("\n提示：若所有组合都 400 且 body 里没有 error.code，问题在入口态（cookie/设备 id/页面 state）；")
        print("      若某个组合返回 error.code=user_not_found，说明结构已对，只是邮箱不存在。")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
