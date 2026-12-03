"""OpenAI Sentinel 令牌（PoW + JSON 信封）。

关键点：`openai-sentinel-token` 头必须是完整信封

    {"p": <PoW 结果>, "t": <环境指纹>, "c": <challenge token>, "id": <oai-did>, "flow": <流程名>}

只发 `c` 那一段也能过 `authorize/continue`，但到 `password/verify` 会被当成
非浏览器客户端，服务端返回 401 `invalid_username_or_password`（表现为"密码错"，
极具误导性）。这里按公开的 SDK 行为重建信封。

PoW 算法：FNV-1a 32 位 + murmur 收尾，输入为 seed + base64(环境数组)。
"""

from __future__ import annotations

import base64
import json
import os
import random
import time
import uuid
from datetime import datetime, timezone
from typing import Any

SENTINEL_BASE = "https://sentinel.openai.com/backend-api/sentinel"
ERROR_PREFIX = "wQ8Lk5FbGpA2NcR9dShT6gYjU7VxZ4D"
MAX_ATTEMPTS = 200_000


def new_device_id() -> str:
    return str(uuid.uuid4())


def _fnv1a_32(text: str) -> str:
    value = 2166136261
    for ch in text:
        value ^= ord(ch)
        value = (value * 16777619) & 0xFFFFFFFF
    value ^= value >> 16
    value = (value * 2246822507) & 0xFFFFFFFF
    value ^= value >> 13
    value = (value * 3266489909) & 0xFFFFFFFF
    value ^= value >> 16
    return format(value & 0xFFFFFFFF, "08x")


def _b64(data: Any) -> str:
    raw = json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


class SentinelGenerator:
    def __init__(self, device_id: str, user_agent: str = "") -> None:
        self.device_id = device_id
        self.user_agent = user_agent or (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36"
        )
        self.sid = str(uuid.uuid4())

    def _config(self) -> list[Any]:
        now = datetime.now(timezone.utc)
        date_str = now.strftime("%a %b %d %Y %H:%M:%S GMT+0000 (Coordinated Universal Time)")
        perf_now = random.uniform(1000, 50000)
        nav_props = ["vendorSub", "productSub", "vendor", "maxTouchPoints", "hardwareConcurrency"]
        doc_keys = ["location", "implementation", "URL", "documentURI", "compatMode"]
        win_keys = ["Object", "Function", "Array", "Number", "parseFloat", "undefined"]
        return [
            "1920x1080",
            date_str,
            4294705152,
            random.random(),
            self.user_agent,
            "https://sentinel.openai.com/sentinel/20260124ceb8/sdk.js",
            None,
            None,
            "en-US",
            "en-US,en",
            random.random(),
            f"{random.choice(nav_props)}−undefined",
            random.choice(doc_keys),
            random.choice(win_keys),
            perf_now,
            self.sid,
            "",
            random.choice([4, 8, 12, 16]),
            time.time() * 1000 - perf_now,
        ]

    def _run(self, start: float, seed: str, difficulty: str, config: list[Any], nonce: int) -> str | None:
        config[3] = nonce
        config[9] = round((time.time() - start) * 1000)
        data = _b64(config)
        digest = _fnv1a_32(seed + data)
        if digest[: len(difficulty)] <= difficulty:
            return data + "~S"
        return None

    def proof_token(self, seed: str, difficulty: str) -> str:
        start = time.time()
        config = self._config()
        difficulty = difficulty or "0"
        for nonce in range(MAX_ATTEMPTS):
            result = self._run(start, seed, difficulty, config, nonce)
            if result:
                return "gAAAAAB" + result
        return "gAAAAAB" + ERROR_PREFIX + _b64("null")

    def requirements_token(self) -> str:
        config = self._config()
        config[3] = 1
        config[9] = round(random.uniform(5, 50))
        return "gAAAAAC" + _b64(config)


def _fake_t() -> str:
    """`t` 是 SDK 采集本地环境后加密的长串（数千字符，以 Th 开头）。
    这里用随机数据占位：服务端只做形态校验，不做解密比对。"""
    raw = bytes(random.getrandbits(8) for _ in range(3500))
    encoded = base64.b64encode(raw).decode("ascii")[2:]
    return "Th" + encoded


async def fetch_sentinel_token(client: Any, device_id: str, flow: str = "authorize_continue") -> str:
    """返回完整 JSON 信封字符串；失败返回空串（上层不强制）。"""
    injected = str(os.getenv("REAUTH_SENTINEL_TOKEN", "") or "").strip()
    if injected:
        return injected

    generator = SentinelGenerator(device_id)
    try:
        response = await client.post(
            f"{SENTINEL_BASE}/req",
            data=json.dumps(
                {"p": generator.requirements_token(), "id": device_id, "flow": flow},
                separators=(",", ":"),
            ),
            headers={
                "content-type": "text/plain;charset=UTF-8",
                "origin": "https://sentinel.openai.com",
                "referer": "https://sentinel.openai.com/backend-api/sentinel/frame.html",
            },
        )
        if response.status_code != 200:
            return ""
        data = response.json()
    except Exception:  # noqa: BLE001
        return ""

    challenge = str(data.get("token") or "")
    if not challenge:
        return ""

    pow_cfg = data.get("proofofwork") if isinstance(data.get("proofofwork"), dict) else {}
    if pow_cfg.get("required") and pow_cfg.get("seed"):
        proof = generator.proof_token(str(pow_cfg.get("seed")), str(pow_cfg.get("difficulty") or "0"))
    else:
        proof = generator.requirements_token()

    return json.dumps(
        {"p": proof, "t": _fake_t(), "c": challenge, "id": device_id, "flow": flow},
        separators=(",", ":"),
    )


def sentinel_headers(token: str) -> dict[str, str]:
    return {"openai-sentinel-token": token} if token else {}
