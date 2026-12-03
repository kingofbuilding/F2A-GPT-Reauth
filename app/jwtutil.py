"""JWT 工具：不校验签名，只做 claims 读取与「占位 id_token」构造。"""

from __future__ import annotations

import base64
import json
import time
from datetime import datetime, timezone
from typing import Any

AUTH_CLAIM = "https://api.openai.com/auth"
PROFILE_CLAIM = "https://api.openai.com/profile"


def b64url_decode(text: str) -> bytes:
    padded = str(text) + "=" * (-len(str(text)) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_payload(token: str) -> dict[str, Any]:
    parts = str(token or "").split(".")
    if len(parts) < 2:
        raise ValueError("token 不是 JWT")
    try:
        data = json.loads(b64url_decode(parts[1]).decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"JWT payload 解析失败：{exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("JWT payload 不是对象")
    return data


def decode_header(token: str) -> dict[str, Any]:
    parts = str(token or "").split(".")
    if not parts or not parts[0]:
        return {}
    try:
        data = json.loads(b64url_decode(parts[0]).decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:  # noqa: BLE001
        return {}


def encode_unsigned(payload: dict[str, Any], header: dict[str, Any] | None = None) -> str:
    head = header or {"alg": "none", "typ": "JWT"}
    h = b64url_encode(json.dumps(head, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    p = b64url_encode(json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    return f"{h}.{p}."


def extract_claims(payload: dict[str, Any]) -> dict[str, Any]:
    auth = payload.get(AUTH_CLAIM) if isinstance(payload.get(AUTH_CLAIM), dict) else {}
    profile = payload.get(PROFILE_CLAIM) if isinstance(payload.get(PROFILE_CLAIM), dict) else {}
    orgs = payload.get("organizations") if isinstance(payload.get("organizations"), list) else []
    first_org = orgs[0] if orgs and isinstance(orgs[0], dict) else {}
    return {
        "email": _text(auth.get("email"), profile.get("email"), payload.get("email")),
        "account_id": _text(
            auth.get("chatgpt_account_id"),
            payload.get("chatgpt_account_id"),
            first_org.get("id"),
        ),
        "user_id": _text(auth.get("chatgpt_user_id"), auth.get("user_id"), payload.get("sub")),
        "plan_type": _text(auth.get("chatgpt_plan_type"), payload.get("chatgpt_plan_type"), first_org.get("plan_type")),
        "exp": payload.get("exp"),
        "iat": payload.get("iat"),
    }


def _text(*values: Any) -> str:
    for value in values:
        if value is None:
            continue
        text = str(value).strip()
        if text:
            return text
    return ""


def iso_from_epoch(value: Any) -> str:
    try:
        epoch = int(value)
    except (TypeError, ValueError):
        return ""
    if epoch <= 0:
        return ""
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def epoch_from_iso(value: str) -> int:
    text = str(value or "").strip()
    if not text:
        return 0
    try:
        return int(datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp())
    except ValueError:
        return 0


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def synthetic_id_token(*, email: str, account_id: str, plan_type: str, user_id: str, expires_at: str) -> str:
    """缺少真实 id_token 时，按 Codex 可解析的 claims 形状造一个占位 JWT。"""
    if not (email or account_id or user_id):
        return ""
    now = int(time.time())
    exp = epoch_from_iso(expires_at) or now + 3600
    payload: dict[str, Any] = {
        "email": email,
        "sub": user_id or account_id,
        "iat": now,
        "exp": exp,
        "synthetic": True,
    }
    if account_id:
        payload["chatgpt_account_id"] = account_id
    if user_id:
        payload["chatgpt_user_id"] = user_id
    if plan_type:
        payload["chatgpt_plan_type"] = plan_type
    payload[AUTH_CLAIM] = {k: v for k, v in {
        "chatgpt_account_id": account_id,
        "chatgpt_user_id": user_id,
        "chatgpt_plan_type": plan_type,
        "email": email,
    }.items() if v}
    return encode_unsigned(payload)
