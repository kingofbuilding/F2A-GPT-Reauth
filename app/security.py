"""会话令牌（HMAC 绑定 IP+UA）与滑动窗口限流。"""

from __future__ import annotations

import hashlib
import hmac
import time
from collections import defaultdict, deque
from typing import Deque

TOKEN_TTL = 12 * 3600


def client_key(ip: str, ua: str) -> str:
    raw = f"{ip}|{ua}".encode("utf-8", "ignore")
    return hashlib.sha256(raw).hexdigest()[:32]


def issue_token(secret: str, ip: str, ua: str, now: float | None = None) -> str:
    stamp = int(now if now is not None else time.time())
    key = client_key(ip, ua)
    sig = hmac.new(secret.encode("utf-8"), f"{stamp}|{key}".encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{stamp}.{sig}"


def verify_token(secret: str, token: str, ip: str, ua: str, now: float | None = None) -> bool:
    text = str(token or "").strip()
    if "." not in text:
        return False
    stamp_text, _, sig = text.partition(".")
    try:
        stamp = int(stamp_text)
    except ValueError:
        return False
    moment = now if now is not None else time.time()
    if stamp > moment + 120 or moment - stamp > TOKEN_TTL:
        return False
    expected = issue_token(secret, ip, ua, now=stamp)
    return hmac.compare_digest(expected, f"{stamp_text}.{sig}")


class RateLimiter:
    """每 key 每分钟最多 limit 次；返回 (allowed, retry_after_seconds)。"""

    def __init__(self, limit: int, window: float = 60.0) -> None:
        self.limit = max(1, limit)
        self.window = window
        self._hits: dict[str, Deque[float]] = defaultdict(deque)

    def check(self, key: str, now: float | None = None) -> tuple[bool, int]:
        moment = now if now is not None else time.time()
        bucket = self._hits[key]
        while bucket and moment - bucket[0] > self.window:
            bucket.popleft()
        if len(bucket) >= self.limit:
            retry = int(self.window - (moment - bucket[0])) + 1
            return False, max(1, retry)
        bucket.append(moment)
        return True, 0

    def reset(self) -> None:
        self._hits.clear()
