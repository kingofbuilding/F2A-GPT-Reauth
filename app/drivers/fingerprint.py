"""浏览器指纹相关的请求头。

参考实现里每个账号随机一套 Chrome 版本 + 每次都带 Datadog RUM 追踪头，
缺了这些，auth.openai.com 更容易把请求判定成非浏览器客户端，直接甩到
「请验证邮箱」这类风控页（表现为 email_otp）。

这里只做两件事：给一组自洽的 Chrome UA / sec-ch-ua 组合，以及 RUM 头。
"""

from __future__ import annotations

import random
from typing import Any

_PROFILES: list[dict[str, Any]] = [
    {
        "major": 136,
        "impersonate": "chrome136",
        "build": 7103,
        "patch": (48, 160),
        "sec_ch_ua": '"Chromium";v="136", "Google Chrome";v="136", "Not.A/Brand";v="99"',
    },
    {
        "major": 131,
        "impersonate": "chrome131",
        "build": 6778,
        "patch": (69, 205),
        "sec_ch_ua": '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
    },
]


def chrome_profile(preferred: str = "") -> dict[str, Any]:
    name = str(preferred or "").strip()
    for item in _PROFILES:
        if item["impersonate"] == name:
            return dict(item)
    return dict(random.choice(_PROFILES))


def user_agent(profile: dict[str, Any]) -> str:
    patch = random.randint(*profile["patch"])
    full = f"{profile['major']}.0.{profile['build']}.{patch}"
    return (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        f"(KHTML, like Gecko) Chrome/{full} Safari/537.36"
    )


def browser_headers(profile: dict[str, Any]) -> dict[str, str]:
    full = f"{profile['major']}.0.{profile['build']}.{random.randint(*profile['patch'])}"
    return {
        "user-agent": user_agent(profile),
        "accept-language": random.choice(
            ["en-US,en;q=0.9", "en-US,en;q=0.9,zh-CN;q=0.8", "en,en-US;q=0.9", "en-US,en;q=0.8"]
        ),
        "sec-ch-ua": profile["sec_ch_ua"],
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-ch-ua-arch": '"x86"',
        "sec-ch-ua-bitness": '"64"',
        "sec-ch-ua-full-version": f'"{full}"',
        "sec-ch-ua-platform-version": f'"{random.randint(10, 15)}.0.0"',
    }


def datadog_headers() -> dict[str, str]:
    """RUM 追踪头：真实前端每次 XHR 都带，缺它反而显眼。"""
    trace_id = str(random.getrandbits(64))
    parent_id = str(random.getrandbits(64))
    trace_hex = format(int(trace_id), "016x")
    parent_hex = format(int(parent_id), "016x")
    return {
        "traceparent": f"00-0000000000000000{trace_hex}-{parent_hex}-01",
        "tracestate": "dd=s:1;o:rum",
        "x-datadog-origin": "rum",
        "x-datadog-parent-id": parent_id,
        "x-datadog-sampling-priority": "1",
        "x-datadog-trace-id": trace_id,
    }
