"""会话 → 目标文件格式。

六种输出：
  sub2api   {exported_at, proxies, accounts:[...]}（可合并多账号）
  cpa       Codex CPA auth json（type/account_id/id_token/access_token/...）
  cockpit   Cockpit Tools 扁平 token 格式
  9router   驼峰命名 + providerSpecificData
  codex     Codex 原生 auth.json（auth_mode/OPENAI_API_KEY/tokens/last_refresh）
  axonhub   AxonHub auth.json（缺失 refresh_token 时写占位符）
"""

from __future__ import annotations

import re
import time
from typing import Any

from .jwtutil import (
    AUTH_CLAIM,
    PROFILE_CLAIM,
    decode_payload,
    epoch_from_iso,
    extract_claims,
    iso_from_epoch,
    now_iso,
    synthetic_id_token,
)

FORMATS: tuple[str, ...] = ("sub2api", "cpa", "cockpit", "9router", "codex", "axonhub")
FORMAT_LABELS = {
    "sub2api": "Sub2 合并 json",
    "cpa": "CPA 文件",
    "cockpit": "Cockpit 文件",
    "9router": "9router 文件",
    "codex": "Codex auth.json",
    "axonhub": "AxonHub 文件",
}

PLAN_LABELS = {
    "free": "Free",
    "plus": "Plus",
    "pro": "Pro",
    "team": "Team",
    "business": "Business",
    "enterprise": "Enterprise",
    "edu": "Edu",
}


class FormatError(ValueError):
    pass


def _text(*values: Any) -> str:
    for value in values:
        if value is None:
            continue
        text = value.strip() if isinstance(value, str) else str(value).strip()
        if text:
            return text
    return ""


def strip_empty(value: Any) -> Any:
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            cleaned = strip_empty(item)
            if cleaned in (None, "", [], {}):
                continue
            out[key] = cleaned
        return out
    if isinstance(value, list):
        return [item for item in (strip_empty(x) for x in value) if item not in (None, "", [], {})]
    return value


def email_key(email: str) -> str:
    text = str(email or "").strip().lower()
    return re.sub(r"[^a-z0-9._+-]+", "_", text).strip("_") or "account"


def safe_filename(email: str) -> str:
    text = str(email or "").strip()
    cleaned = re.sub(r'[\\/:*?"<>|\s]+', "_", text)
    return cleaned.strip("._") or "account"


# --------------------------------------------------------------------------- #
# 归一化
# --------------------------------------------------------------------------- #


def normalize_session(session: dict[str, Any], email_hint: str = "") -> dict[str, Any]:
    if not isinstance(session, dict):
        raise FormatError("session 必须是对象")
    access_token = _text(session.get("accessToken"), session.get("access_token"))
    if not access_token:
        raise FormatError("缺少 accessToken")

    try:
        payload = decode_payload(access_token)
    except ValueError as exc:
        raise FormatError(f"accessToken 无法解析：{exc}") from exc
    claims = extract_claims(payload)

    auth = payload.get(AUTH_CLAIM) if isinstance(payload.get(AUTH_CLAIM), dict) else {}
    profile = payload.get(PROFILE_CLAIM) if isinstance(payload.get(PROFILE_CLAIM), dict) else {}
    user = session.get("user") if isinstance(session.get("user"), dict) else {}
    account = session.get("account") if isinstance(session.get("account"), dict) else {}
    credentials = session.get("credentials") if isinstance(session.get("credentials"), dict) else {}

    expires_at = iso_from_epoch(payload.get("exp"))
    exported_at = now_iso()
    email = _text(
        user.get("email"),
        session.get("email"),
        profile.get("email"),
        payload.get("email"),
        claims["email"],
        credentials.get("email"),
        email_hint,
    ).lower()
    account_id = _text(
        auth.get("chatgpt_account_id"),
        claims["account_id"],
        session.get("account_id"),
        session.get("chatgptAccountId"),
        credentials.get("chatgpt_account_id"),
        account.get("id"),
        (session.get("providerSpecificData") or {}).get("chatgptAccountId")
        if isinstance(session.get("providerSpecificData"), dict)
        else "",
    )
    user_id = _text(
        auth.get("chatgpt_user_id"),
        auth.get("user_id"),
        claims["user_id"],
        session.get("user_id"),
        session.get("chatgptUserId"),
        credentials.get("chatgpt_user_id"),
    )
    plan_type = _text(
        auth.get("chatgpt_plan_type"),
        claims["plan_type"],
        session.get("plan_type"),
        session.get("planType"),
        credentials.get("plan_type"),
        account.get("planType"),
        (session.get("providerSpecificData") or {}).get("chatgptPlanType")
        if isinstance(session.get("providerSpecificData"), dict)
        else "",
    ).lower()

    id_token = _text(session.get("idToken"), session.get("id_token"), credentials.get("id_token"))
    synthetic = False
    if not id_token:
        id_token = synthetic_id_token(
            email=email,
            account_id=account_id,
            plan_type=plan_type,
            user_id=user_id,
            expires_at=expires_at,
        )
        synthetic = bool(id_token)

    exp_epoch = epoch_from_iso(expires_at)
    return {
        "access_token": access_token,
        "session_token": _text(session.get("sessionToken"), session.get("session_token")),
        "refresh_token": _text(
            session.get("refreshToken"),
            session.get("refresh_token"),
            credentials.get("refresh_token"),
        ),
        "id_token": id_token,
        "synthetic_id_token": synthetic,
        "email": email,
        "account_id": account_id,
        "user_id": user_id,
        "plan_type": plan_type,
        "expires_at": expires_at,
        "expires_in": max(0, exp_epoch - int(time.time())) if exp_epoch else 0,
        "exported_at": exported_at,
        "name": email or "ChatGPT Account",
    }


# --------------------------------------------------------------------------- #
# 六种格式
# --------------------------------------------------------------------------- #


def build_sub2api_account(item: dict[str, Any]) -> dict[str, Any]:
    return strip_empty(
        {
            "name": item["name"],
            "platform": "openai",
            "type": "oauth",
            "concurrency": 10,
            "priority": 1,
            "credentials": {
                "access_token": item["access_token"],
                "refresh_token": item["refresh_token"],
                "id_token": item["id_token"],
                "chatgpt_account_id": item["account_id"],
                "chatgpt_user_id": item["user_id"],
                "email": item["email"],
                "expires_at": item["expires_at"],
                "expires_in": item["expires_in"],
                "plan_type": item["plan_type"],
            },
            "extra": {
                "email": item["email"],
                "email_key": email_key(item["email"]),
                "name": item["name"],
                "source": "chatgpt_web_session",
                "last_refresh": item["exported_at"],
            },
            "auto_pause_on_expired": True,
        }
    )


def build_cpa(item: dict[str, Any]) -> dict[str, Any]:
    return strip_empty(
        {
            "type": "codex",
            "account_id": item["account_id"],
            "chatgpt_account_id": item["account_id"],
            "email": item["email"],
            "name": item["name"],
            "plan_type": item["plan_type"],
            "chatgpt_plan_type": item["plan_type"],
            "id_token": item["id_token"],
            "id_token_synthetic": item["synthetic_id_token"] or None,
            "access_token": item["access_token"],
            "refresh_token": item["refresh_token"],
            "session_token": item["session_token"],
            "last_refresh": item["exported_at"],
            "expired": item["expires_at"],
        }
    )


def build_cockpit(item: dict[str, Any], note: str = "") -> dict[str, Any]:
    return strip_empty(
        {
            "type": "codex",
            "id_token": item["id_token"],
            "access_token": item["access_token"],
            "refresh_token": item["refresh_token"],
            "account_id": item["account_id"],
            "last_refresh": item["exported_at"],
            "email": item["email"],
            "expired": item["expires_at"],
            "account_note": note,
        }
    )


def build_9router(item: dict[str, Any]) -> dict[str, Any]:
    return strip_empty(
        {
            "accessToken": item["access_token"],
            "refreshToken": item["refresh_token"],
            "expiresAt": item["expires_at"],
            "testStatus": "active",
            "expiresIn": item["expires_in"],
            "providerSpecificData": {
                "chatgptAccountId": item["account_id"],
                "chatgptPlanType": item["plan_type"],
            },
            "id": item["account_id"],
            "provider": "codex",
            "authType": "oauth",
            "name": item["name"],
            "email": item["email"],
            "priority": 9,
            "isActive": True,
            "createdAt": item["exported_at"],
            "updatedAt": item["exported_at"],
        }
    )


def build_codex(item: dict[str, Any]) -> dict[str, Any]:
    """Codex CLI 原生 ~/.codex/auth.json。"""
    return {
        "auth_mode": "chatgpt",
        "OPENAI_API_KEY": None,
        "tokens": {
            "id_token": item["id_token"],
            "access_token": item["access_token"],
            "refresh_token": item["refresh_token"] or "",
            "account_id": item["account_id"] or "",
        },
        "last_refresh": item["exported_at"],
    }


def build_axonhub(item: dict[str, Any]) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "auth_mode": "chatgpt",
        "last_refresh": item["exported_at"],
        "tokens": {
            "access_token": item["access_token"],
            "refresh_token": item["refresh_token"] or "__missing_refresh_token__",
            "id_token": item["id_token"],
        },
    }
    if not item["refresh_token"]:
        payload["axonhub_refresh_token_placeholder"] = True
        payload["axonhub_note"] = "refresh_token is a placeholder; access_token works only until it expires."
    return payload


def build_all(session: dict[str, Any], email_hint: str = "", note: str = "") -> tuple[dict[str, Any], dict[str, Any]]:
    item = normalize_session(session, email_hint)
    return item, {
        "sub2api": build_sub2api_account(item),
        "cpa": build_cpa(item),
        "cockpit": build_cockpit(item, note),
        "9router": build_9router(item),
        "codex": build_codex(item),
        "axonhub": build_axonhub(item),
    }


def build_sub2api_document(items: list[dict[str, Any]], exported_at: str | None = None) -> dict[str, Any]:
    return {
        "exported_at": exported_at or now_iso(),
        "proxies": [],
        "accounts": [build_sub2api_account(item) for item in items],
    }


# --------------------------------------------------------------------------- #
# 反向：任意来源 json → 统一 session
# --------------------------------------------------------------------------- #


def session_from_any(payload: Any, email_hint: str = "") -> dict[str, Any]:
    """把 ChatGPT web session / Codex auth.json / AxonHub / 9router / sub2api 导入件统一成 session。"""
    if isinstance(payload, list):
        if not payload:
            raise FormatError("输入是空数组")
        return session_from_any(payload[0], email_hint)
    if not isinstance(payload, dict):
        raise FormatError("输入必须是 JSON 对象或数组")

    # 1) sub2api 导出件
    accounts = payload.get("accounts")
    if isinstance(accounts, list) and accounts:
        first = accounts[0]
        if isinstance(first, dict):
            credentials = first.get("credentials") if isinstance(first.get("credentials"), dict) else {}
            if credentials.get("access_token"):
                return _session_from_credentials(credentials, _text(first.get("name"), email_hint))
        raise FormatError("sub2api 文件里没有可用账号")

    # 2) 单个 sub2api 账号对象
    if isinstance(payload.get("credentials"), dict) and payload["credentials"].get("access_token"):
        return _session_from_credentials(payload["credentials"], _text(payload.get("name"), email_hint))

    # 3) Codex / AxonHub auth.json
    tokens = payload.get("tokens")
    if isinstance(tokens, dict) and tokens.get("access_token"):
        return {
            "access_token": _text(tokens.get("access_token")),
            "id_token": _text(tokens.get("id_token")),
            "refresh_token": _text(tokens.get("refresh_token")),
            "session_token": _text(payload.get("session_token")),
            "email": _text(payload.get("email"), email_hint),
            "account_id": _text(tokens.get("account_id"), payload.get("account_id")),
            "last_refresh": _text(payload.get("last_refresh")),
        }

    # 4) ChatGPT web session / 9router / CPA 扁平结构
    access = _text(payload.get("accessToken"), payload.get("access_token"))
    if access:
        return {
            "accessToken": access,
            "idToken": _text(payload.get("idToken"), payload.get("id_token")),
            "refreshToken": _text(payload.get("refreshToken"), payload.get("refresh_token")),
            "sessionToken": _text(payload.get("sessionToken"), payload.get("session_token")),
            "email": _text(payload.get("email"), email_hint),
            "user": payload.get("user") if isinstance(payload.get("user"), dict) else {},
            "account_id": _text(payload.get("account_id"), payload.get("chatgpt_account_id")),
            "plan_type": _text(payload.get("plan_type"), payload.get("chatgpt_plan_type")),
            "providerSpecificData": payload.get("providerSpecificData")
            if isinstance(payload.get("providerSpecificData"), dict)
            else {},
        }

    raise FormatError("无法识别的输入：需要 accessToken / access_token / credentials.access_token 之一")


def _session_from_credentials(credentials: dict[str, Any], name: str = "") -> dict[str, Any]:
    return {
        "access_token": _text(credentials.get("access_token")),
        "id_token": _text(credentials.get("id_token")),
        "refresh_token": _text(credentials.get("refresh_token")),
        "email": _text(credentials.get("email"), name),
        "account_id": _text(credentials.get("chatgpt_account_id")),
        "plan_type": _text(credentials.get("plan_type")),
    }
