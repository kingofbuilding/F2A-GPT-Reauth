"""探测 password/verify 与 mfa 端点的新契约（字符串 → 对象？是否要 state）。

    python tools/diagnose_password.py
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
from urllib.parse import parse_qs, urlparse  # noqa: E402

EMAIL = f"probe-{uuid.uuid4().hex[:10]}@example.com"
PASSWORD = "Probe-Not-Real-9f3a!"


async def post(client: httpx.AsyncClient, path: str, body: dict, extra: dict | None = None) -> httpx.Response:
    headers = {
        "content-type": "application/json",
        "accept": "application/json",
        "origin": AUTH_HOST,
        "referer": f"{AUTH_HOST}/log-in/password",
    }
    if extra:
        headers.update(extra)
    return await client.post(f"{AUTH_HOST}{path}", json=body, headers=headers)


def brief(response: httpx.Response) -> str:
    text = response.text or ""
    try:
        data = json.loads(text)
    except Exception:  # noqa: BLE001
        return text[:200].replace("\n", " ")
    if isinstance(data, dict):
        if data.get("error"):
            err = data["error"]
            return f"error={err.get('code')} :: {str(err.get('message'))[:150]}"
        page = data.get("page")
        if isinstance(page, dict):
            return f"page.type={page.get('type')} continue_url={str(data.get('continue_url',''))[:60]}"
    return json.dumps(data, ensure_ascii=False)[:200]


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
        sh = sentinel_headers(sentinel)

        r = await post(
            client,
            "/api/accounts/authorize/continue",
            {"username": {"value": EMAIL, "kind": "email"}, "screen_hint": "login"},
            {**sh, "oai-device-id": device_id},
        )
        data = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
        continue_url = str(data.get("continue_url") or "")
        state = parse_qs(urlparse(continue_url).query).get("state", [""])[0]
        print(f"[continue] HTTP {r.status_code} {brief(r)}")
        print(f"           state={state[:10]}…  (len={len(state)})\n")

        await asyncio.sleep(1.0)
        variants = [
            ("password 字符串", {"password": PASSWORD}),
            ("password 对象{value}", {"password": {"value": PASSWORD}}),
            ("password 对象+state", {"password": {"value": PASSWORD}, "state": state}),
        ]
        for tag, body in variants:
            try:
                r = await post(client, "/api/accounts/password/verify", body, {**sh, "oai-device-id": device_id})
                print(f"[{tag:22s}] HTTP {r.status_code} {brief(r)}")
            except Exception as exc:  # noqa: BLE001
                print(f"[{tag:22s}] FAIL {exc}")
            await asyncio.sleep(1.2)

        # 等"密码错"之后不该继续，但这里只探契约，mfa 用空 body 看报错
        for tag, body in [("issue_challenge {}", {}), ("issue_challenge {state}", {"state": state})]:
            try:
                r = await post(client, "/api/accounts/mfa/issue_challenge", body, {**sh, "oai-device-id": device_id})
                print(f"[{tag:22s}] HTTP {r.status_code} {brief(r)}")
            except Exception as exc:  # noqa: BLE001
                print(f"[{tag:22s}] FAIL {exc}")
            await asyncio.sleep(1.2)

        for tag, body in [
            ("mfa 字符串", {"code": "123456"}),
            ("mfa 对象{value}", {"code": {"value": "123456"}}),
        ]:
            try:
                r = await post(client, "/api/accounts/mfa/verify", body, {**sh, "oai-device-id": device_id})
                print(f"[{tag:22s}] HTTP {r.status_code} {brief(r)}")
            except Exception as exc:  # noqa: BLE001
                print(f"[{tag:22s}] FAIL {exc}")
            await asyncio.sleep(1.2)
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
