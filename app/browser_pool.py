"""CDP 浏览器池：多开 Chrome 实例（各自 profile + 端口），供多账号并行登录。

为什么不能只开多个标签页：cookie 是 per-profile 的，同一实例里所有标签共享
登录态，账号会互相顶号。要做到真并行，必须做到「一账号一实例」。

配置（逗号分隔的调试端口）：

    REAUTH_CDP_ENDPOINTS=http://127.0.0.1:9222,http://127.0.0.1:9223

第一个端点复用 REAUTH_CHROME_PROFILE（保留你已登录的会话），
后续端点自动派生 `chrome-profile-2`、`chrome-profile-3`…

池子大小 = 端点数量 = 该驱动的最大并发数。
"""

from __future__ import annotations

import asyncio
import pathlib
from dataclasses import dataclass
from typing import Any

from .browser_launcher import chrome_process_count, cdp_alive, default_profile, ensure_chrome
from .config import Settings


@dataclass(frozen=True)
class Slot:
    cdp: str
    profile: str

    @property
    def port(self) -> str:
        return self.cdp.rstrip("/").rsplit(":", 1)[-1]


def slots_from_settings(settings: Settings) -> list[Slot]:
    raw = str(getattr(settings, "cdp_endpoints", "") or "").strip()
    endpoints = [item.strip() for item in raw.split(",") if item.strip()] or [settings.browser_cdp]
    base = str(getattr(settings, "chrome_profile", "") or "auto")
    if base.strip().lower() == "auto":
        # 用户要求「用我自己的 Chrome」：Chrome 没开就复用其 profile；
        # 开着则直接用专用目录，省掉每次都尝试→失败→回退的 20 秒
        base = default_profile()
        if chrome_process_count() > 0:
            base = str(pathlib.Path(settings.data_dir) / "chrome-profile")
    root = pathlib.Path(base).parent

    dedicated_root = pathlib.Path(settings.data_dir)
    slots: list[Slot] = []
    for index, endpoint in enumerate(endpoints):
        if index == 0:
            profile = base
        elif base.strip().lower() == "auto" or base == default_profile():
            profile = str(dedicated_root / f"chrome-profile-{index + 1}")
        else:
            profile = str(root / f"{pathlib.Path(base).name}-{index + 1}")
        slots.append(Slot(cdp=endpoint, profile=profile))
    return slots


class BrowserPool:
    """简单的信号量式池子：acquire 拿一个空闲实例，release 归还。"""

    def __init__(self, slots: list[Slot], proxy: str = "") -> None:
        self.slots = slots
        self.proxy = proxy
        self._queue: asyncio.Queue[Slot] = asyncio.Queue()
        for slot in slots:
            self._queue.put_nowait(slot)

    @property
    def size(self) -> int:
        return max(1, len(self.slots))

    async def acquire(self) -> Slot:
        return await self._queue.get()

    async def release(self, slot: Slot) -> None:
        await self._queue.put(slot)

    async def ensure_all(self) -> list[dict[str, object]]:
        """把池子里所有实例拉起来（已活着的不重复开窗）。"""
        results: list[dict[str, object]] = []
        for slot in self.slots:
            ok, how = await asyncio.to_thread(ensure_chrome, slot.cdp, slot.profile, proxy=self.proxy)
            results.append({"cdp": slot.cdp, "profile": slot.profile, "ok": ok, "how": how})
        return results

    def status(self) -> list[dict[str, object]]:
        return [
            {"cdp": slot.cdp, "profile": slot.profile, "alive": cdp_alive(slot.cdp), "idle": self._queue.qsize() > 0}
            for slot in self.slots
        ]


_POOLS: dict[tuple[str, ...], BrowserPool] = {}


def get_pool(settings: Settings) -> BrowserPool:
    slots = slots_from_settings(settings)
    key = tuple(f"{s.cdp}|{s.profile}" for s in slots)
    pool = _POOLS.get(key)
    if pool is None:
        pool = BrowserPool(slots, proxy=str(getattr(settings, "proxy_url", "") or ""))
        _POOLS[key] = pool
    return pool


# --------------------------------------------------------------------------- #
# 常驻连接：每个端点只 connect 一次，跨任务复用浏览器与标签页
# --------------------------------------------------------------------------- #

_STATE: dict[str, Any] = {"pw": None, "browsers": {}, "pages": {}}
_STATE_LOCK = asyncio.Lock()


async def _get_playwright() -> Any:
    if _STATE["pw"] is None:
        from playwright.async_api import async_playwright  # noqa: PLC0415

        _STATE["pw"] = await async_playwright().start()
    return _STATE["pw"]


async def get_page(cdp: str) -> tuple[Any, Any]:
    """返回 (context, page)；连接与页面都尽量复用，避免每次都握手 20+ 秒。"""
    async with _STATE_LOCK:
        pw = await _get_playwright()
        browser = _STATE["browsers"].get(cdp)
        if browser is None or not browser.is_connected():
            browser = await pw.chromium.connect_over_cdp(cdp)
            _STATE["browsers"][cdp] = browser
        context = browser.contexts[0] if browser.contexts else await browser.new_context()
        page = _STATE["pages"].get(cdp)
        if page is None or page.is_closed():
            page = await context.new_page()
            _STATE["pages"][cdp] = page
        return context, page


def forget(cdp: str) -> None:
    _STATE["browsers"].pop(cdp, None)
    _STATE["pages"].pop(cdp, None)


def page_is_reusable(cdp: str) -> bool:
    page = _STATE["pages"].get(cdp)
    return bool(page is not None and not page.is_closed())
