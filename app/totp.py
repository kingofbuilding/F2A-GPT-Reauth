"""RFC 6238 TOTP / RFC 4226 HOTP，纯标准库实现（不依赖 pyotp）。

只做一件事：给定 base32 密钥，本地算出当前 6 位动态码。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time
from typing import Iterator

__all__ = [
    "normalize_secret",
    "base32_decode",
    "hotp",
    "totp",
    "totp_candidates",
    "seconds_remaining",
    "extract_secret",
]


def normalize_secret(secret: str) -> str:
    """去掉空格/短横线/等号，统一大写；容忍 otpauth URI 与大小写混写。"""
    text = extract_secret(secret)
    cleaned = "".join(ch for ch in text.upper() if ch.isalnum() or ch == "=")
    return cleaned.rstrip("=").replace(" ", "")


def extract_secret(raw: str) -> str:
    """支持裸密钥、`secret=XXX`、完整 otpauth://totp/... 链接三种写法。"""
    text = str(raw or "").strip()
    if not text:
        return ""
    if text.lower().startswith("otpauth://"):
        # otpauth://totp/Issuer:acct?secret=ABC&issuer=...&digits=6
        query = text.split("?", 1)[-1]
        for pair in query.split("&"):
            if "=" not in pair:
                continue
            key, _, value = pair.partition("=")
            if key.lower() == "secret":
                return value.strip()
        return ""
    if "secret=" in text.lower():
        fragment = text.lower().split("secret=", 1)[1]
        return fragment.split("&")[0].split()[0].strip()
    return text


def base32_decode(secret: str) -> bytes:
    text = normalize_secret(secret)
    if not text:
        raise ValueError("2FA 密钥为空")
    padded = text + "=" * (-len(text) % 8)
    try:
        raw = base64.b32decode(padded, casefold=True)
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"2FA 密钥不是合法 base32：{exc}") from exc
    if len(raw) < 10:
        raise ValueError("2FA 密钥长度不足（至少 80 bit）")
    return raw


def hotp(key: bytes, counter: int, digits: int = 6) -> str:
    message = struct.pack(">Q", int(counter))
    digest = hmac.new(key, message, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    chunk = digest[offset : offset + 4]
    code = struct.unpack(">I", chunk)[0] & 0x7FFFFFFF
    return str(code % (10**digits)).zfill(digits)


def totp(secret: str, at: float | None = None, digits: int = 6, period: int = 30, offset: int = 0) -> str:
    """offset 为时间片偏移，+1 表示取下一个 30s 窗口的码。"""
    key = base32_decode(secret)
    moment = time.time() if at is None else float(at)
    counter = int(moment // period) + int(offset)
    return hotp(key, counter, digits)


def totp_candidates(
    secret: str, digits: int = 6, period: int = 30, skew: int = 1, at: float | None = None
) -> Iterator[tuple[int, str]]:
    """返回 (offset, code)，优先当前窗口，其次前一窗口、后一窗口，用于时钟漂移重试。"""
    ordered = [0]
    for step in range(1, max(0, skew) + 1):
        ordered.extend([-step, step])
    for offset in ordered:
        yield offset, totp(secret, at=at, digits=digits, period=period, offset=offset)


def seconds_remaining(period: int = 30, at: float | None = None) -> int:
    moment = time.time() if at is None else float(at)
    return int(period - (moment % period))
