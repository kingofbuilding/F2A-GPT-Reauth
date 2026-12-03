"""网络层探针：不提交任何账号，只验证「出口 + 指纹后端 + 登录入口 + sentinel」。

真实使用前先跑这个，避免把「代理不通」误判成「密码错误」。

    python tools/probe_flow.py
    REAUTH_PROXY=http://127.0.0.1:7890 python tools/probe_flow.py
"""

from __future__ import annotations

import asyncio
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from app.config import SETTINGS  # noqa: E402
from app.drivers.openai_protocol import AUTH_HOST, ProtocolDriver, page_type  # noqa: E402
from app.drivers.sentinel import fetch_sentinel_token, new_device_id  # noqa: E402
from app.drivers.transport import backend_available, open_client  # noqa: E402

PROBE_EMAIL = "probe-flow@example.com"


async def main() -> int:
    driver = ProtocolDriver(SETTINGS)
    ok = True
    print(f"proxy     : {SETTINGS.proxy_url or '(直连)'}")
    print(f"transport : {'curl_cffi 可用' if backend_available() else 'httpx（无 TLS 伪装）'}"
          f" / impersonate={driver.profile['impersonate'] or '(off)'}")
    print(f"ua        : {driver.ua}\n")

    device_id = new_device_id()
    async with open_client(
        SETTINGS, headers={**driver.headers}, impersonate=driver.profile["impersonate"]
    ) as client:
        print(f"实际后端  : {client.backend}")
        client.set_cookie("oai-did", device_id, domain=".openai.com")
        client.set_cookie("oai-did", device_id, domain=".chatgpt.com")

        try:
            auth_url = await driver._signin_entry(client, PROBE_EMAIL, device_id)
            print(f"[1] 登录入口  : {auth_url.split('?')[0]}")
        except Exception as exc:  # noqa: BLE001
            print(f"[1] 登录入口  : FAIL {type(exc).__name__}: {exc}")
            return 1

        try:
            landing = await driver._warm(client, auth_url)
            print(f"[2] 落地页    : {landing.get('url', landing)}")
        except Exception as exc:  # noqa: BLE001
            print(f"[2] 落地页    : FAIL {exc}")
            return 1

        try:
            token = await fetch_sentinel_token(client, device_id, "authorize_continue")
            print(f"[3] sentinel  : {'len=' + str(len(token)) if token else '空'}")
        except Exception as exc:  # noqa: BLE001
            print(f"[3] sentinel  : FAIL {exc}")
            ok = False

        try:
            payload, status = await driver._post_adaptive(
                client,
                "/api/accounts/authorize/continue",
                {"username": {"value": PROBE_EMAIL, "kind": "email"}},
                {"username": PROBE_EMAIL},
                sentinel=await fetch_sentinel_token(client, device_id, "authorize_continue"),
                device_id=device_id,
                referer=f"{AUTH_HOST}/log-in",
            )
            print(f"[4] continue  : HTTP {status} page={page_type(payload) or '-'}")
        except Exception as exc:  # noqa: BLE001
            print(f"[4] continue  : FAIL {type(exc).__name__}: {str(exc)[:120]}")
            ok = False

        try:
            response = await client.get("https://chatgpt.com/api/auth/session", headers={"accept": "application/json"})
            print(f"[5] 会话端点  : HTTP {response.status_code}")
        except Exception as exc:  # noqa: BLE001
            print(f"[5] 会话端点  : FAIL {exc}")
            ok = False

    print("\n结论：" + ("链路可达，可以提交真实账号。" if ok else "存在失败项，先修网络/指纹再谈登录。"))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
