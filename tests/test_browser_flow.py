from __future__ import annotations

import unittest

from app.browser_flow import next_action


class NextActionTest(unittest.TestCase):
    def test_callback_is_done(self) -> None:
        self.assertEqual(next_action("http://localhost:1455/auth/callback?code=x"), "done")
        self.assertEqual(next_action("https://x/auth/callback?code=x"), "done")

    def test_cloudflare_challenge(self) -> None:
        self.assertEqual(next_action("https://auth.openai.com/oauth/authorize", "Just a moment..."), "wait_challenge")

    def test_password_page(self) -> None:
        self.assertEqual(
            next_action("https://auth.openai.com/log-in/password", "登录", has_password=True),
            "fill_password",
        )

    def test_code_beats_password(self) -> None:
        """MFA 页有时同时存在隐藏的 password 输入，验证码优先。"""
        self.assertEqual(
            next_action("https://auth.openai.com/mfa-challenge/abc", "验证", has_password=True, has_code=True),
            "fill_code",
        )

    def test_email_before_consent(self) -> None:
        self.assertEqual(
            next_action("https://auth.openai.com/log-in", "登录", has_email=True, has_consent=True),
            "fill_email",
        )

    def test_email_otp_page(self) -> None:
        action = next_action("https://auth.openai.com/email-verification?auth_page=x", "验证邮箱")
        self.assertEqual(action, "email_otp")

    def test_phone_blocked(self) -> None:
        self.assertEqual(next_action("https://auth.openai.com/add-phone", "x"), "blocked_phone")

    def test_consent(self) -> None:
        self.assertEqual(next_action("https://auth.openai.com/sign-in-with-chatgpt/codex/consent", "x"), "consent")

    def test_unknown_waits(self) -> None:
        self.assertEqual(next_action("https://auth.openai.com/about-you", "x"), "wait")


if __name__ == "__main__":
    unittest.main()
