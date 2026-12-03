from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from app.device import forget, get_device_id


class DeviceIdTest(unittest.TestCase):
    def test_per_account_stable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            first = get_device_id(data, "a@b.com", "per-account")
            second = get_device_id(data, "a@b.com", "per-account")
            third = get_device_id(data, "c@d.com", "per-account")
            self.assertEqual(first, second)
            self.assertNotEqual(first, third)

    def test_global_shares(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            self.assertEqual(
                get_device_id(data, "a@b.com", "global"),
                get_device_id(data, "c@d.com", "global"),
            )

    def test_random_differs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            self.assertNotEqual(
                get_device_id(data, "a@b.com", "random"),
                get_device_id(data, "a@b.com", "random"),
            )

    def test_persists_across_calls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            value = get_device_id(data, "x@y.com", "per-account")
            self.assertTrue((data / "devices.json").exists())
            self.assertEqual(value, get_device_id(data, "x@y.com", "per-account"))

    def test_forget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            old = get_device_id(data, "x@y.com", "per-account")
            self.assertTrue(forget(data, "x@y.com"))
            new = get_device_id(data, "x@y.com", "per-account")
            self.assertNotEqual(old, new)
            self.assertFalse(forget(data, "nobody@y.com"))


if __name__ == "__main__":
    unittest.main()
