from __future__ import annotations

import base64
import hashlib
import json
import unittest

from app.pkce import Pkce, REDIRECT_URI
from app.security import RateLimiter, client_key, issue_token, verify_token


class PkceTest(unittest.TestCase):
    def test_s256_challenge(self) -> None:
        pkce = Pkce.create()
        expected = (
            base64.urlsafe_b64encode(hashlib.sha256(pkce.verifier.encode()).digest()).decode().rstrip("=")
        )
        self.assertEqual(pkce.challenge, expected)
        self.assertGreaterEqual(len(pkce.verifier), 43)
        self.assertLessEqual(len(pkce.verifier), 128)
        self.assertNotIn("=", pkce.challenge)
        self.assertTrue(pkce.state)

    def test_redirect_uri(self) -> None:
        self.assertEqual(REDIRECT_URI, "http://localhost:1455/auth/callback")

    def test_unique(self) -> None:
        a, b = Pkce.create(), Pkce.create()
        self.assertNotEqual(a.verifier, b.verifier)
        self.assertNotEqual(a.state, b.state)


class TokenTest(unittest.TestCase):
    def test_roundtrip(self) -> None:
        token = issue_token("secret", "1.2.3.4", "UA/1.0")
        self.assertTrue(verify_token("secret", token, "1.2.3.4", "UA/1.0"))

    def test_bind_ip_and_ua(self) -> None:
        token = issue_token("secret", "1.2.3.4", "UA/1.0")
        self.assertFalse(verify_token("secret", token, "1.2.3.5", "UA/1.0"))
        self.assertFalse(verify_token("secret", token, "1.2.3.4", "UA/2.0"))
        self.assertFalse(verify_token("other", token, "1.2.3.4", "UA/1.0"))

    def test_tampered(self) -> None:
        token = issue_token("secret", "1.2.3.4", "UA/1.0")
        stamp, _, sig = token.partition(".")
        self.assertFalse(verify_token("secret", f"{stamp}.{'0' * len(sig)}", "1.2.3.4", "UA/1.0"))
        self.assertFalse(verify_token("secret", "garbage", "1.2.3.4", "UA/1.0"))

    def test_expired(self) -> None:
        token = issue_token("secret", "1.2.3.4", "UA/1.0", now=1_600_000_000)
        self.assertFalse(verify_token("secret", token, "1.2.3.4", "UA/1.0"))

    def test_client_key_stable(self) -> None:
        self.assertEqual(client_key("1.1.1.1", "ua"), client_key("1.1.1.1", "ua"))
        self.assertNotEqual(client_key("1.1.1.1", "ua"), client_key("1.1.1.2", "ua"))


class LimiterTest(unittest.TestCase):
    def test_window(self) -> None:
        limiter = RateLimiter(2, window=60)
        self.assertTrue(limiter.check("k", now=100)[0])
        self.assertTrue(limiter.check("k", now=101)[0])
        allowed, retry = limiter.check("k", now=102)
        self.assertFalse(allowed)
        self.assertGreater(retry, 0)
        self.assertTrue(limiter.check("k", now=200)[0])

    def test_isolated_keys(self) -> None:
        limiter = RateLimiter(1)
        self.assertTrue(limiter.check("a")[0])
        self.assertTrue(limiter.check("b")[0])
        self.assertFalse(limiter.check("a")[0])


if __name__ == "__main__":
    unittest.main()
