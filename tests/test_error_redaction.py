from __future__ import annotations

import unittest

from app.drivers.openai_protocol import _safe_detail


class SafeDetailTest(unittest.TestCase):
    def test_password_never_leaks(self) -> None:
        detail = _safe_detail(
            {"password": "_uedK#Jd9!Ekb5kq"},
            {"code": "invalid_username_or_password", "message": "Login failed."},
            param="",
        )
        self.assertNotIn("_uedK", detail)
        self.assertIn("invalid_username_or_password", detail)
        self.assertIn("password", detail)  # 字段名可以出现，值不行

    def test_username_and_code_redacted(self) -> None:
        detail = _safe_detail(
            {"username": {"value": "a@b.com", "kind": "email"}, "code": "123456", "type": "totp"},
            {"code": "missing_required_parameter", "param": "id"},
            param="id",
        )
        self.assertNotIn("a@b.com", detail)
        self.assertNotIn("123456", detail)
        # 只保留字段名与类型，不保留任何字符串值
        self.assertNotIn("totp", detail)
        self.assertIn('"type"', detail)
        self.assertIn('"param": "id"', detail)

    def test_tokens_redacted(self) -> None:
        detail = _safe_detail(
            {"access_token": "eyJhbGciOi.payload", "refresh_token": "v1|secret"},
            {"code": "invalid_grant"},
        )
        self.assertNotIn("eyJhbGciOi", detail)
        self.assertNotIn("v1|secret", detail)

    def test_non_sensitive_values_kept_as_shape(self) -> None:
        detail = _safe_detail({"type": "totp", "screen_hint": "login"}, None)
        self.assertIn('"screen_hint": "<str>"', detail)


if __name__ == "__main__":
    unittest.main()
