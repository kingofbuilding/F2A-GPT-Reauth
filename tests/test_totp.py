from __future__ import annotations

import unittest

from app.totp import base32_decode, hotp, normalize_secret, seconds_remaining, totp, totp_candidates

# RFC 4226 附录 D：secret = "12345678901234567890"
RFC_SECRET_B32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
RFC_SECRET_ASCII = "12345678901234567890"


class HotpTest(unittest.TestCase):
    def test_rfc4226_vectors(self) -> None:
        key = RFC_SECRET_ASCII.encode()
        expected = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"]
        for counter, want in enumerate(expected):
            self.assertEqual(hotp(key, counter), want, f"counter={counter}")


class TotpTest(unittest.TestCase):
    def test_rfc6238_vectors_sha1(self) -> None:
        vectors = [
            (59, "94287082"),
            (1111111109, "07081804"),
            (1111111111, "14050471"),
            (1234567890, "89005924"),
            (2000000000, "69279037"),
            (20000000000, "65353130"),
        ]
        for moment, want in vectors:
            self.assertEqual(totp(RFC_SECRET_B32, at=moment, digits=8), want, f"t={moment}")

    def test_six_digits_prefix(self) -> None:
        self.assertEqual(totp(RFC_SECRET_B32, at=59, digits=6), "287082"[-6:])

    def test_offset_and_candidates(self) -> None:
        moment = 1_700_000_000
        base = totp(RFC_SECRET_B32, at=moment)
        nxt = totp(RFC_SECRET_B32, at=moment + 30)
        self.assertNotEqual(base, nxt)
        codes = [code for _, code in totp_candidates(RFC_SECRET_B32, skew=1, at=moment)]
        self.assertEqual(codes[0], base)
        self.assertIn(nxt, codes)

    def test_otpauth_and_spaces(self) -> None:
        secret = "JBSW Y3DP EHPK 3PXP"
        self.assertEqual(normalize_secret(secret), "JBSWY3DPEHPK3PXP")
        uri = "otpauth://totp/OpenAI:me@example.com?secret=JBSWY3DPEHPK3PXP&issuer=OpenAI&digits=6&period=30"
        self.assertEqual(normalize_secret(uri), "JBSWY3DPEHPK3PXP")
        self.assertEqual(len(totp(uri)), 6)

    def test_invalid_secret(self) -> None:
        with self.assertRaises(ValueError):
            base32_decode("!!!!")
        with self.assertRaises(ValueError):
            base32_decode("")

    def test_seconds_remaining(self) -> None:
        self.assertEqual(seconds_remaining(30, at=1_700_000_000), 10)


if __name__ == "__main__":
    unittest.main()
