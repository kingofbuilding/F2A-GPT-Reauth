"""HTTP 传输适配层：优先 curl_cffi（真实 Chrome TLS 指纹），退回 httpx。

为什么要有这一层：`auth.openai.com` 对 TLS 指纹敏感。纯 httpx 的
OpenSSL 握手特征与 Chrome 不一致，风控更容易把请求打到验证页。
参考实现用 curl_cffi 的 `impersonate=chromeXXX`，这里做成可插拔：

  * 装了 curl_cffi 且 REAUTH_IMPERSONATE 非空 → 用它，按 profile 伪装
  * 否则退回 httpx（功能不变，只是指纹更"脚本"）

两者的请求参数名不一样（follow_redirects / allow_redirects），下面统一。
"""

from __future__ import annotations

import contextlib
from typing import Any, AsyncIterator

import httpx

from ..config import Settings

try:  # pragma: no cover - 取决于环境
    from curl_cffi.requests import AsyncSession as _CffiAsyncSession
except Exception:  # noqa: BLE001
    _CffiAsyncSession = None


class HttpClient:
    """把 httpx 与 curl_cffi 的差异收敛成一套调用。"""

    def __init__(self, inner: Any, *, is_cffi: bool, timeout: float) -> None:
        self._inner = inner
        self._is_cffi = is_cffi
        self._timeout = timeout

    @property
    def backend(self) -> str:
        return "curl_cffi" if self._is_cffi else "httpx"

    @property
    def cookies(self) -> Any:
        return self._inner.cookies

    def set_cookie(self, name: str, value: str, domain: str = "") -> None:
        for kwargs in ({"domain": domain} if domain else {}, {}):
            try:
                self._inner.cookies.set(name, value, **kwargs)
                return
            except TypeError:
                continue
            except Exception:  # noqa: BLE001
                return

    async def get(self, url: str, **kwargs: Any) -> Any:
        return await self._request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> Any:
        return await self._request("POST", url, **kwargs)

    async def _request(self, method: str, url: str, **kwargs: Any) -> Any:
        follow = kwargs.pop("follow_redirects", False)
        timeout = kwargs.pop("timeout", None) or self._timeout
        if self._is_cffi:
            return await self._inner.request(
                method, url, allow_redirects=follow, timeout=timeout, **kwargs
            )
        return await self._inner.request(
            method, url, follow_redirects=follow, timeout=timeout, **kwargs
        )

    async def aclose(self) -> None:
        with contextlib.suppress(Exception):
            if self._is_cffi:
                await self._inner.close()
            else:
                await self._inner.aclose()


def backend_available() -> bool:
    return _CffiAsyncSession is not None


@contextlib.asynccontextmanager
async def open_client(
    settings: Settings, *, headers: dict[str, str], impersonate: str = ""
) -> AsyncIterator[HttpClient]:
    timeout = settings.timeout
    proxy = settings.proxy_url or ""

    if _CffiAsyncSession is not None and impersonate:
        session = _CffiAsyncSession(
            impersonate=impersonate,
            timeout=timeout,
            headers=headers,
            trust_env=False,
        )
        if proxy:
            with contextlib.suppress(Exception):
                session.proxies = {"http": proxy, "https": proxy}
        client = HttpClient(session, is_cffi=True, timeout=timeout)
        try:
            yield client
        finally:
            await client.aclose()
        return

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(timeout, connect=30.0),
        proxy=proxy or None,
        follow_redirects=False,
        headers=headers,
    ) as raw:
        yield HttpClient(raw, is_cffi=False, timeout=timeout)
