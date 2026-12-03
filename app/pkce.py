"""PKCE (RFC 7636) + state 生成。"""

from __future__ import annotations

import base64
import hashlib
import secrets
from dataclasses import dataclass

REDIRECT_PORT = 1455
REDIRECT_URI = f"http://localhost:{REDIRECT_PORT}/auth/callback"


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def b64url_decode(text: str) -> bytes:
    padded = text + "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


@dataclass(frozen=True)
class Pkce:
    verifier: str
    challenge: str
    state: str

    @classmethod
    def create(cls, verifier_length: int = 64) -> "Pkce":
        # verifier 仅允许 ALPHA / DIGIT / "-._~"，token_urlsafe 天然满足
        verifier = secrets.token_urlsafe(verifier_length)[:verifier_length]
        challenge = b64url(hashlib.sha256(verifier.encode("ascii")).digest())
        return cls(verifier=verifier, challenge=challenge, state=secrets.token_urlsafe(24))
