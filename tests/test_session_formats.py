from __future__ import annotations

import json
import time
import unittest

from app.jwtutil import encode_unsigned, extract_claims, iso_from_epoch
from app.session_formats import (
    FORMATS,
    FormatError,
    build_all,
    build_sub2api_document,
    email_key,
    normalize_session,
    safe_filename,
    session_from_any,
)

T0 = int(time.time())


def make_access_token(exp_offset: int = 3600) -> str:
    return encode_unsigned(
        {
            "exp": T0 + exp_offset,
            "iat": T0,
            "sub": "user-abc",
            "email": "User@Example.com",
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "acct-123",
                "chatgpt_user_id": "user-abc",
                "chatgpt_plan_type": "plus",
            },
        }
    )


class NormalizeTest(unittest.TestCase):
    def test_claims(self) -> None:
        item = normalize_session({"access_token": make_access_token(), "session_token": "st", "refresh_token": "rt"})
        self.assertEqual(item["email"], "user@example.com")
        self.assertEqual(item["account_id"], "acct-123")
        self.assertEqual(item["plan_type"], "plus")
        self.assertTrue(item["id_token"])  # 自动合成占位 id_token
        self.assertTrue(item["synthetic_id_token"])
        self.assertGreater(item["expires_in"], 3000)

    def test_missing_access_token(self) -> None:
        with self.assertRaises(FormatError):
            normalize_session({"foo": 1})

    def test_non_jwt_access_token(self) -> None:
        with self.assertRaises(FormatError):
            normalize_session({"access_token": "not-a-jwt"})

    def test_email_hint_used(self) -> None:
        token = make_access_token()
        item = normalize_session({"access_token": token}, "hint@example.com")
        self.assertEqual(item["email"], "user@example.com")  # JWT claims 优先


class FormatTest(unittest.TestCase):
    def setUp(self) -> None:
        self.session = {
            "access_token": make_access_token(),
            "refresh_token": "v1|refresh",
            "id_token": "header.payload.sig",
            "session_token": "sess-token",
            "email": "user@example.com",
        }
        self.item, self.payloads = build_all(self.session, "user@example.com")

    def test_all_formats_present(self) -> None:
        self.assertEqual(set(self.payloads), set(FORMATS))

    def test_cpa(self) -> None:
        cpa = self.payloads["cpa"]
        self.assertEqual(cpa["type"], "codex")
        self.assertEqual(cpa["account_id"], "acct-123")
        self.assertEqual(cpa["chatgpt_plan_type"], "plus")
        self.assertEqual(cpa["refresh_token"], "v1|refresh")
        self.assertEqual(cpa["session_token"], "sess-token")
        json.dumps(cpa)  # 必须可序列化

    def test_sub2api(self) -> None:
        doc = build_sub2api_document([self.item])
        self.assertIn("exported_at", doc)
        self.assertEqual(doc["proxies"], [])
        account = doc["accounts"][0]
        self.assertEqual(account["platform"], "openai")
        self.assertEqual(account["type"], "oauth")
        self.assertEqual(account["credentials"]["chatgpt_account_id"], "acct-123")
        self.assertEqual(account["extra"]["email_key"], email_key("user@example.com"))

    def test_cockpit_and_9router(self) -> None:
        self.assertEqual(self.payloads["cockpit"]["type"], "codex")
        self.assertEqual(self.payloads["cockpit"]["expired"], self.item["expires_at"])
        nine = self.payloads["9router"]
        self.assertEqual(nine["provider"], "codex")
        self.assertEqual(nine["authType"], "oauth")
        self.assertEqual(nine["providerSpecificData"]["chatgptPlanType"], "plus")
        self.assertTrue(nine["isActive"])

    def test_codex_auth_json(self) -> None:
        codex = self.payloads["codex"]
        self.assertEqual(codex["auth_mode"], "chatgpt")
        self.assertIsNone(codex["OPENAI_API_KEY"])
        self.assertEqual(codex["tokens"]["account_id"], "acct-123")
        self.assertIn("last_refresh", codex)

    def test_axonhub_placeholder(self) -> None:
        item, payloads = build_all({"access_token": make_access_token()})
        self.assertEqual(payloads["axonhub"]["tokens"]["refresh_token"], "__missing_refresh_token__")
        self.assertTrue(payloads["axonhub"]["axonhub_refresh_token_placeholder"])
        self.assertEqual(item["refresh_token"], "")

    def test_expires_in_non_negative(self) -> None:
        item = normalize_session({"access_token": make_access_token(exp_offset=-100)})
        self.assertEqual(item["expires_in"], 0)
        self.assertEqual(item["expires_at"], iso_from_epoch(T0 - 100))


class ReverseTest(unittest.TestCase):
    def test_from_web_session(self) -> None:
        session = session_from_any({"accessToken": make_access_token(), "sessionToken": "st", "user": {"email": "x@y.com"}})
        self.assertEqual(session["sessionToken"], "st")
        item = normalize_session(session)
        self.assertEqual(item["account_id"], "acct-123")

    def test_from_codex_auth(self) -> None:
        payload = {
            "auth_mode": "chatgpt",
            "tokens": {"access_token": make_access_token(), "id_token": "a.b.c", "refresh_token": "rt", "account_id": "acct-123"},
        }
        session = session_from_any(payload)
        self.assertEqual(session["refresh_token"], "rt")

    def test_from_sub2api_export(self) -> None:
        doc = build_sub2api_document([normalize_session({"access_token": make_access_token()})])
        session = session_from_any(doc)
        self.assertTrue(session["access_token"].startswith("ey"))

    def test_from_9router(self) -> None:
        payload = {"accessToken": make_access_token(), "refreshToken": "rt", "providerSpecificData": {"chatgptAccountId": "acct-123"}}
        session = session_from_any(payload)
        self.assertEqual(session["providerSpecificData"]["chatgptAccountId"], "acct-123")

    def test_unknown(self) -> None:
        with self.assertRaises(FormatError):
            session_from_any({"hello": "world"})


class FilenameTest(unittest.TestCase):
    def test_safe(self) -> None:
        self.assertEqual(safe_filename("a@b.com"), "a@b.com")
        self.assertEqual(safe_filename("a/b:c*d"), "a_b_c_d")
        self.assertEqual(safe_filename(""), "account")

    def test_email_key(self) -> None:
        self.assertEqual(email_key("A+B@Example.com"), "a+b_example.com")


if __name__ == "__main__":
    unittest.main()
