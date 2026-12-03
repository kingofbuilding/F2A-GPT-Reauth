from __future__ import annotations

import unittest

from app.drivers.mock import MockDriver
from app.drivers.openai_browser import BrowserDriver
from app.drivers.openai_cdp import CdpDriver
from app.drivers.openai_protocol import ProtocolDriver


class ConcurrencyTest(unittest.TestCase):
    """浏览器类驱动共享 profile/cookie，必须声明串行，否则多账号会串号。"""

    def test_cdp_is_serial(self) -> None:
        self.assertEqual(CdpDriver.max_concurrency, 1)

    def test_browser_is_serial(self) -> None:
        self.assertEqual(BrowserDriver.max_concurrency, 1)

    def test_protocol_allows_parallel(self) -> None:
        self.assertFalse(hasattr(ProtocolDriver, "max_concurrency"))
        self.assertFalse(hasattr(MockDriver, "max_concurrency"))


if __name__ == "__main__":
    unittest.main()
