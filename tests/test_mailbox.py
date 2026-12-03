from __future__ import annotations

import email
import unittest
from email.message import EmailMessage

from app.mailbox import MailConfig, candidates, extract_code, looks_relevant, message_to_text


class ExtractCodeTest(unittest.TestCase):
    def test_prefers_code_near_keyword(self) -> None:
        text = "Order 2024-06-01. Your verification code is 483920. Expires in 10 minutes."
        self.assertEqual(extract_code(text), "483920")

    def test_chinese(self) -> None:
        self.assertEqual(extract_code("您的验证码为 731905，10 分钟内有效。"), "731905")

    def test_ignores_timestamps(self) -> None:
        text = "Sent at 12:34:56 on 2026-12-03. Your code: 550011"
        self.assertEqual(extract_code(text), "550011")

    def test_falls_back_to_last_six_digits(self) -> None:
        self.assertEqual(extract_code("nothing here 111111 222222"), "222222")

    def test_no_code(self) -> None:
        self.assertEqual(extract_code("no digits at all"), "")
        self.assertEqual(extract_code(""), "")

    def test_seven_digits_not_matched(self) -> None:
        self.assertEqual(extract_code("1234567"), "")


class MessageTextTest(unittest.TestCase):
    def _plain(self, body: str) -> email.message.Message:
        message = EmailMessage()
        message["From"] = "noreply@tm.openai.com"
        message["Subject"] = "Your OpenAI verification code"
        message.set_content(body)
        return email.message_from_string(message.as_string())

    def test_plain_text(self) -> None:
        message = self._plain("Your code is 246810")
        text = message_to_text(message)
        self.assertIn("246810", text)
        self.assertEqual(extract_code(text), "246810")

    def test_html_script_stripped(self) -> None:
        raw = (
            'Content-Type: text/html; charset="utf-8"\r\n'
            "From: noreply@tm.openai.com\r\n"
            "Subject: =?utf-8?b?6aqM6K+B56CB?=\r\n\r\n"
            "<html><head><style>.x{width:1440px}</style></head>"
            "<body><script>var t=999999;</script><p>验证码：<b>135790</b></p></body></html>"
        )
        message = email.message_from_string(raw)
        text = message_to_text(message)
        self.assertNotIn("999999", text)
        self.assertNotIn("1440", text)
        self.assertEqual(extract_code(text), "135790")

    def test_looks_relevant(self) -> None:
        message = self._plain("x")
        self.assertTrue(looks_relevant(message))
        other = email.message_from_string("From: a@b.com\r\nSubject: invoice\r\n\r\nhello")
        self.assertFalse(looks_relevant(other))


class CandidatesTest(unittest.TestCase):
    def test_first_hit(self) -> None:
        self.assertEqual(candidates(["no code", "code 908172"]), "908172")


class MailConfigTest(unittest.TestCase):
    def test_ready(self) -> None:
        self.assertFalse(MailConfig(host="", user="a", password="b").ready)
        self.assertTrue(MailConfig(host="imap.mail.me.com", user="a@b.com", password="app-pass").ready)


if __name__ == "__main__":
    unittest.main()
