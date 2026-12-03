"""FastAPI 入口：只管接口与任务投递，业务在 runner 里。

设计约束：
  * 结果只在内存 + 任务目录，TTL 到期自动销毁；
  * 所有写操作要 `X-REAUTH-TOKEN`（HMAC 绑定 IP+UA），防脚本直刷；
  * 不暴露 /docs /openapi.json，不落任何密钥到前端。
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import pathlib
import time
from typing import Any, Literal

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from .account_parser import ParseError, parse_text
from .browser_launcher import cdp_alive
from .browser_launcher import status as cdp_status
from .browser_pool import get_pool
from .buildinfo import build_id, features
from .config import BASE_DIR, SETTINGS
from .jobs import JobStore
from .runner import JobRunner
from .security import RateLimiter, client_key, issue_token, verify_token
from .session_formats import FORMAT_LABELS, FORMATS, PLAN_LABELS

INDEX_HTML = BASE_DIR / "web" / "index.html"

store = JobStore(SETTINGS.job_ttl)
runner = JobRunner(store, SETTINGS)
api_limiter = RateLimiter(SETTINGS.rate_limit_per_minute)
submit_limiter = RateLimiter(SETTINGS.submit_limit_per_minute)
_tasks: set[asyncio.Task] = set()


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI):
    async def janitor() -> None:
        while True:
            await asyncio.sleep(300)
            try:
                store.prune(SETTINGS.jobs_dir)
            except Exception:  # noqa: BLE001
                pass

    async def warm() -> None:
        """常驻看护：启动时预热，之后每 20s 检查一次，实例掉了自动补起来。"""
        await asyncio.sleep(1.0)
        pool = get_pool(SETTINGS)
        while True:
            try:
                missing = [slot for slot in pool.slots if not cdp_alive(slot.cdp)]
                if missing:
                    await pool.ensure_all()
            except Exception:  # noqa: BLE001
                pass
            await asyncio.sleep(20)

    task = asyncio.create_task(janitor())
    warm_task = asyncio.create_task(warm())
    try:
        yield
    finally:
        for item in (task, warm_task):
            item.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task


app = FastAPI(
    title="reauth-web",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=lifespan,
)


# --------------------------------------------------------------------------- #
# 请求模型
# --------------------------------------------------------------------------- #


class SubmitBody(BaseModel):
    text: str = Field(default="", max_length=200_000)
    formats: list[str] = Field(default_factory=lambda: list(FORMATS))
    driver: str = Field(default="", max_length=16)


class ParseBody(BaseModel):
    text: str = Field(default="", max_length=200_000)


class ConvertBody(BaseModel):
    payload: Any = None
    formats: list[str] = Field(default_factory=lambda: list(FORMATS))
    email: str = ""


# --------------------------------------------------------------------------- #
# 工具
# --------------------------------------------------------------------------- #


def _ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "127.0.0.1"


def _ua(request: Request) -> str:
    return request.headers.get("user-agent", "")[:400]


def _token_from(request: Request) -> str:
    """令牌三种来源：请求头（脚本/前端 fetch）、Cookie（<a> 下载）、query（自测）。"""
    header = request.headers.get("x-reauth-token", "")
    if header:
        return header
    cookie = request.cookies.get("reauth_session", "")
    if cookie:
        return cookie
    return request.query_params.get("token", "")


def _guard(request: Request) -> tuple[str, str, str]:
    """限流 + 令牌校验，返回 (ip, ua, owner)。"""
    ip, ua = _ip(request), _ua(request)
    ok, retry = api_limiter.check(f"api:{ip}")
    if not ok:
        raise HTTPException(status_code=429, detail={"code": "rate_limited", "message": "请求太频繁", "retry_after": retry})
    token = _token_from(request)
    if not verify_token(SETTINGS.signing_secret, token, ip, ua):
        raise HTTPException(
            status_code=401,
            detail={"code": "bad_token", "message": "会话令牌无效或已过期，请刷新页面"},
        )
    return ip, ua, client_key(ip, ua)


def _clean_formats(formats: list[str]) -> list[str]:
    cleaned = [f for f in dict.fromkeys(formats or []) if f in FORMATS]
    if not cleaned:
        cleaned = list(FORMATS)
    return cleaned


def _spawn(coro: Any) -> None:
    task = asyncio.create_task(coro)
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)


@app.exception_handler(HTTPException)
async def http_error_handler(request: Request, exc: HTTPException) -> JSONResponse:
    detail = exc.detail
    if isinstance(detail, dict):
        body = {"error": detail}
    else:
        body = {"error": {"code": f"http_{exc.status_code}", "message": str(detail)}}
    return JSONResponse(status_code=exc.status_code, content=body, headers=getattr(exc, "headers", None))


# --------------------------------------------------------------------------- #
# 页面与元信息
# --------------------------------------------------------------------------- #


@app.get("/")
async def index() -> FileResponse:
    if not INDEX_HTML.exists():
        raise HTTPException(status_code=500, detail={"code": "missing_ui", "message": "web/index.html 缺失"})
    return FileResponse(INDEX_HTML, media_type="text/html; charset=utf-8")


@app.get("/robots.txt")
async def robots() -> Any:
    from fastapi.responses import PlainTextResponse

    return PlainTextResponse("User-agent: *\nDisallow: /\n")


@app.get("/api/health")
async def health() -> dict[str, Any]:
    return {
        "ok": True,
        "jobs": len(store),
        "driver": SETTINGS.driver,
        "build": build_id(),
        "features": features(),
        "imap_configured": bool(SETTINGS.imap_host and SETTINGS.imap_password),
        "ts": int(time.time()),
    }


@app.post("/api/cdp/warm")
async def cdp_warm(request: Request) -> dict[str, Any]:
    """预热：把所有 CDP 实例拉起来，避免第一个任务等浏览器启动。"""
    _guard(request)
    pool = get_pool(SETTINGS)
    results = await pool.ensure_all()
    return {"ok": all(item["ok"] for item in results), "instances": results}


@app.get("/api/cdp/status")
async def cdp_state() -> dict[str, Any]:
    pool = get_pool(SETTINGS)
    slots = pool.status()
    return {
        "cdp": SETTINGS.browser_cdp,
        "alive": any(slot["alive"] for slot in slots),
        "instances": slots,
        "size": pool.size,
        "chrome": cdp_status(SETTINGS.browser_cdp).get("chrome", ""),
    }


@app.get("/api/config")
async def config() -> dict[str, Any]:
    return {
        "site_title": SETTINGS.site_title,
        "driver": SETTINGS.driver,
        "drivers": ["protocol", "cdp"],
        "browser_cdp": SETTINGS.browser_cdp,
        "cdp_alive": any(slot["alive"] for slot in get_pool(SETTINGS).status()),
        "cdp_instances": get_pool(SETTINGS).size,
        "formats": [{"key": key, "label": FORMAT_LABELS.get(key, key)} for key in FORMATS],
        "plan_labels": PLAN_LABELS,
        "max_accounts": SETTINGS.max_accounts,
        "concurrency": SETTINGS.concurrency,
        "github_url": SETTINGS.github_url,
        "proxy_configured": bool(SETTINGS.proxy),
        "build": build_id(),
        "features": features(),
    }


@app.post("/api/token")
async def token(request: Request) -> JSONResponse:
    ip = _ip(request)
    ok, retry = api_limiter.check(f"token:{ip}")
    if not ok:
        raise HTTPException(status_code=429, detail={"code": "rate_limited", "message": "请求太频繁", "retry_after": retry})
    value = issue_token(SETTINGS.signing_secret, ip, _ua(request))
    response = JSONResponse({"token": value, "ttl": 12 * 3600})
    # 下载链接是 <a href>，带不了自定义头，所以同时种一个 HttpOnly cookie
    response.set_cookie(
        "reauth_session",
        value,
        max_age=12 * 3600,
        httponly=True,
        samesite="lax",
        path="/",
    )
    return response


@app.post("/api/parse")
async def parse_preview(request: Request, body: ParseBody) -> dict[str, Any]:
    """逐行预检：前端边输入边显示「识别到几个账号 / 哪一行有问题」。"""
    _guard(request)
    accounts, errors = parse_text(body.text)
    return {
        "count": len(accounts),
        "accounts": [
            {
                "line": a.line_no,
                "email": a.email,
                "has_password": bool(a.password),
                "has_2fa": bool(a.secret),
                "note": a.note,
                # 多 @ 或点在 @ 前：社区里确实存在，但值得提示
                "unusual": a.email.count("@") > 1 or ".@" in a.email,
            }
            for a in accounts
        ],
        "errors": [{"line": e.line_no, "message": e.message, "raw": e.raw[:80]} for e in errors][:100],
        "lines": len([line for line in str(body.text or "").splitlines() if line.strip()]),
    }


# --------------------------------------------------------------------------- #
# 协议重登
# --------------------------------------------------------------------------- #


@app.post("/api/submit")
async def submit(request: Request, body: SubmitBody) -> dict[str, Any]:
    ip, _ua_value, owner = _guard(request)
    ok, retry = submit_limiter.check(f"submit:{ip}")
    if not ok:
        raise HTTPException(status_code=429, detail={"code": "rate_limited", "message": "提交太频繁", "retry_after": retry})
    if store.active_for_owner(owner) >= SETTINGS.max_jobs_per_ip:
        raise HTTPException(status_code=429, detail={"code": "too_many_jobs", "message": "当前有任务在跑，请稍后"})

    accounts, errors = parse_text(body.text)
    if not accounts:
        return JSONResponse(
            status_code=400,
            content={
                "error": {"code": "no_accounts", "message": "没有可处理的账号行"},
                "lines": [{"line": e.line_no, "message": e.message} for e in errors][:50],
            },
        )
    if len(accounts) > SETTINGS.max_accounts:
        raise HTTPException(
            status_code=400,
            detail={"code": "too_many_accounts", "message": f"单次最多 {SETTINGS.max_accounts} 个账号"},
        )

    driver_name = (body.driver or SETTINGS.driver).lower()
    if driver_name not in {"protocol", "cdp", "browser", "mock"}:
        driver_name = SETTINGS.driver
    job = store.create("relogin", owner, _clean_formats(body.formats), driver_name)
    job.accounts = []
    _spawn(runner.run_relogin(job, accounts))
    return {
        "job": job.public(),
        "accepted": [a.to_public() for a in accounts],
        "rejected": [{"line": e.line_no, "message": e.message} for e in errors][:50],
    }


# --------------------------------------------------------------------------- #
# 本地格式转换
# --------------------------------------------------------------------------- #


@app.post("/api/convert")
async def convert(request: Request, body: ConvertBody) -> dict[str, Any]:
    _ip_value, _ua_value, owner = _guard(request)
    payload = body.payload
    if isinstance(payload, str):
        text = payload.strip()
        if not text:
            raise HTTPException(status_code=400, detail={"code": "empty", "message": "请粘贴 JSON"})
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise HTTPException(
                status_code=400,
                detail={"code": "bad_json", "message": f"JSON 解析失败：{exc.msg} (line {exc.lineno})"},
            )
    if payload is None:
        raise HTTPException(status_code=400, detail={"code": "empty", "message": "请粘贴 JSON"})

    job = store.create("convert", owner, _clean_formats(body.formats), "local")
    _spawn(runner.run_convert(job, payload, body.email.strip()))
    return {"job": job.public()}


# --------------------------------------------------------------------------- #
# 任务查询与下载
# --------------------------------------------------------------------------- #


def _owned_job(request: Request, job_id: str):
    _ip_value, _ua_value, owner = _guard(request)
    job = store.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail={"code": "job_gone", "message": "任务不存在或已过期"})
    if job.owner != owner:
        raise HTTPException(status_code=403, detail={"code": "forbidden", "message": "任务不属于当前会话"})
    return job


def _public_job(job: Any) -> dict[str, Any]:
    payload = job.public()
    for account in payload["accounts"]:
        account.pop("_item", None)
        account.pop("_payloads", None)
    return payload


@app.get("/api/job/{job_id}")
async def job_detail(request: Request, job_id: str) -> dict[str, Any]:
    return {"job": _public_job(_owned_job(request, job_id))}


@app.get("/api/job/{job_id}/files/{name}")
async def job_file(request: Request, job_id: str, name: str) -> FileResponse:
    job = _owned_job(request, job_id)
    safe_name = pathlib.Path(name).name
    if safe_name != name:
        raise HTTPException(status_code=400, detail={"code": "bad_name", "message": "非法文件名"})
    path = (SETTINGS.jobs_dir / job.id / safe_name).resolve()
    job_dir = (SETTINGS.jobs_dir / job.id).resolve()
    if job_dir not in path.parents or not path.exists():
        raise HTTPException(status_code=404, detail={"code": "file_gone", "message": "文件不存在或已清理"})
    return FileResponse(path, media_type="application/json", filename=safe_name)


@app.get("/api/job/{job_id}/zip")
async def job_zip(request: Request, job_id: str) -> FileResponse:
    job = _owned_job(request, job_id)
    if not job.zip_name:
        raise HTTPException(status_code=404, detail={"code": "no_zip", "message": "没有可打包的文件"})
    path = (SETTINGS.jobs_dir / job.id / job.zip_name).resolve()
    if not path.exists():
        raise HTTPException(status_code=404, detail={"code": "file_gone", "message": "压缩包已清理"})
    return FileResponse(path, media_type="application/zip", filename=f"reauth-{job.id}.zip")


# --------------------------------------------------------------------------- #
# 兜底 404
# --------------------------------------------------------------------------- #


@app.exception_handler(404)
async def not_found(request: Request, exc: Any) -> JSONResponse:
    if request.url.path.startswith("/api/"):
        return JSONResponse(status_code=404, content={"error": {"code": "not_found", "message": "接口不存在"}})
    return JSONResponse(status_code=404, content={"error": {"code": "not_found", "message": "页面不存在"}})


__all__ = ["app", "store", "runner", "ParseError", "Literal"]
