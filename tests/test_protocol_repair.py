from __future__ import annotations

import unittest

from app.drivers.openai_protocol import build_authorize_url, page_payload, page_type, pick_mfa_factor, repair_body


class RepairBodyTest(unittest.TestCase):
    def test_unknown_parameter_dropped(self) -> None:
        body = {"password": "x", "state": "abc"}
        fixed = repair_body(body, {}, {"code": "unknown_parameter", "param": "state"})
        self.assertEqual(fixed, {"password": "x"})

    def test_invalid_type_wraps_username(self) -> None:
        fixed = repair_body({"username": "a@b.com"}, {}, {"code": "invalid_type", "param": "username"})
        self.assertEqual(fixed, {"username": {"value": "a@b.com", "kind": "email"}})

    def test_invalid_type_unwraps_username(self) -> None:
        """旧接口要字符串，新接口要对象——两个方向都要能修。"""
        fixed = repair_body(
            {"username": {"value": "a@b.com", "kind": "email"}},
            {},
            {"code": "invalid_type", "param": "username"},
        )
        self.assertEqual(fixed, {"username": "a@b.com"})

    def test_invalid_type_wraps_password(self) -> None:
        fixed = repair_body({"password": "pw"}, {}, {"code": "invalid_type", "param": "password"})
        self.assertEqual(fixed, {"password": {"value": "pw"}})

    def test_missing_root_param_from_ctx(self) -> None:
        fixed = repair_body(
            {"code": "123456"},
            {"type": "totp"},
            {"code": "missing_required_parameter", "param": "type"},
        )
        self.assertEqual(fixed, {"code": "123456", "type": "totp"})

    def test_missing_nested_kind(self) -> None:
        fixed = repair_body(
            {"username": {"value": "a@b.com"}},
            {},
            {"code": "missing_required_parameter", "param": "username.kind"},
        )
        self.assertEqual(fixed, {"username": {"value": "a@b.com", "kind": "email"}})

    def test_missing_id_uses_ctx(self) -> None:
        fixed = repair_body(
            {"code": "111111", "type": "totp"},
            {"id": "factor-1"},
            {"code": "missing_required_parameter", "param": "id"},
        )
        self.assertEqual(fixed["id"], "factor-1")

    def test_unrepairable(self) -> None:
        self.assertIsNone(repair_body({"a": 1}, {}, {"code": "invalid_type", "param": "zzz"}))
        self.assertIsNone(repair_body({"a": 1}, {}, {"code": "missing_required_parameter", "param": "unknown"}))
        self.assertIsNone(repair_body({"a": 1}, {}, "not-a-dict"))
        self.assertIsNone(repair_body({"a": 1}, {}, {"code": "rate_limited", "param": "a"}))


class PageShapeTest(unittest.TestCase):
    def test_page_type_variants(self) -> None:
        self.assertEqual(page_type({"page": {"type": "login_password"}}), "login_password")
        self.assertEqual(page_type({"type": "MFA_TOTP"}), "mfa_totp")
        self.assertEqual(page_type({}), "")

    def test_page_payload(self) -> None:
        self.assertEqual(page_payload({"page": {"payload": {"a": 1}}}), {"a": 1})
        self.assertEqual(page_payload({"payload": {"b": 2}}), {"b": 2})
        self.assertEqual(page_payload({}), {})

    def test_factor_selection(self) -> None:
        payload = {"page": {"payload": {"factors": [{"id": "f-sms", "type": "sms"}, {"id": "f-totp", "type": "totp"}]}}}
        self.assertEqual(pick_mfa_factor(payload)["id"], "f-totp")

    def test_factor_flat(self) -> None:
        payload = {"page": {"payload": {"id": "mfa-1", "challenge_id": "ch-1"}}}
        factor = pick_mfa_factor(payload)
        self.assertEqual(factor["id"], "mfa-1")
        self.assertEqual(factor["challenge_id"], "ch-1")

    def test_factor_missing(self) -> None:
        self.assertEqual(pick_mfa_factor({}), {})


class AuthorizeUrlTest(unittest.TestCase):
    def test_default_matches_reference(self) -> None:
        """默认参数必须与参考实现一致：4 项 scope，无 originator / simplified_flow。"""
        from app.pkce import Pkce

        url = build_authorize_url(Pkce.create())
        for token in (
            "client_id=app_EMoamEEZ73f0CkXaXp7hrann",
            "code_challenge_method=S256",
            "scope=openid+profile+email+offline_access",
            "redirect_uri=http%3A%2F%2Flocalhost%3A1455%2Fauth%2Fcallback",
        ):
            self.assertIn(token, url)
        for absent in ("originator", "codex_cli_simplified_flow", "api.connectors"):
            self.assertNotIn(absent, url)

    def test_extended_adds_client_params(self) -> None:
        from app.pkce import Pkce

        url = build_authorize_url(Pkce.create(), extended=True)
        for token in ("originator=codex_cli_rs", "codex_cli_simplified_flow=true", "api.connectors.read"):
            self.assertIn(token, url)


if __name__ == "__main__":
    unittest.main()
