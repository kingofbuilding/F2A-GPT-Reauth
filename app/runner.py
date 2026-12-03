"""任务编排：解析 → 登录 → 2FA → 换 token → 生成六种文件 → 打包。"""

from __future__ import annotations

import asyncio
import time
from typing import Any

from .account_parser import Account
from .config import Settings
from .drivers import DriverError, StepReporter, get_driver
from .exporter import account_filename, human_size, json_bytes, make_zip, unique_path, write_json
from .jobs import Job, JobStore
from .session_formats import FORMATS, build_all, build_sub2api_document, safe_filename
from .session_formats import normalize_session


def _register_file(
    job: Job,
    path: Any,
    account_email: str,
    record: dict[str, Any] | None,
    add_to_record: bool = True,
) -> None:
    """登记产物：写进 job.files（去重），必要时也写进账号卡片。"""
    try:
        size = path.stat().st_size
    except OSError:
        size = 0
    if all(f["name"] != path.name for f in job.files):
        job.files.append(
            {
                "name": path.name,
                "size": size,
                "size_human": human_size(size),
                "account": account_email,
            }
        )
    if add_to_record and record is not None and path.name not in record.setdefault("files", []):
        record["files"].append(path.name)


def _now() -> float:
    return time.time()


class JobRunner:
    def __init__(self, store: JobStore, settings: Settings) -> None:
        self.store = store
        self.settings = settings
        self._pace_lock = asyncio.Lock()
        self._last_login = 0.0

    # ------------------------------------------------------------------ #

    async def run_relogin(self, job: Job, accounts: list[Account]) -> None:
        started_at = time.monotonic()
        job.status = "running"
        job.touch()
        job.accounts = [
            {
                "line_no": acc.line_no,
                "email": acc.email,
                "masked_password": acc.masked_password,
                "status": "pending",
                "plan_type": "",
                "steps": [],
                "files": [],
                "error": None,
                "expires_at": "",
                "has_refresh_token": False,
            }
            for acc in accounts
        ]
        try:
            driver = get_driver(self.settings, job.driver)
            job.driver = driver.name
        except DriverError as exc:
            job.status = "failed"
            job.error = exc.message
            return

        # 浏览器类驱动共享同一个 profile/cookie，必须串行，否则 A 的会话会被 B 顶掉
        limit = getattr(driver, "max_concurrency", 0) or self.settings.concurrency
        semaphore = asyncio.Semaphore(max(1, int(limit)))
        items: list[dict[str, Any]] = []

        async def handle(index: int, account: Account) -> None:
            record = job.accounts[index]
            acc_started = time.monotonic()
            try:
                await _handle_inner(index, account, record)
            finally:
                record["seconds"] = round(time.monotonic() - acc_started, 2)

        async def _handle_inner(index: int, account: Account, record: dict[str, Any]) -> None:
            async with semaphore:
                await self._pace()
                record["status"] = "running"
                await self._step(record, "解析", "ok", f"第 {account.line_no} 行，2FA 已识别")
                job.touch()

                async def emit(name: str, status: str, detail: str) -> None:
                    await self._step(record, name, status, detail)
                    job.touch()

                report = StepReporter(emit)
                try:
                    session = await asyncio.wait_for(
                        driver.login(account.email, account.password, account.secret, report),
                        timeout=self.settings.timeout,
                    )
                except asyncio.TimeoutError:
                    await self._step(record, "登录", "fail", "登录超时")
                    record["status"] = "failed"
                    record["error"] = {"code": "timeout", "message": "登录超时"}
                    return
                except DriverError as exc:
                    await self._step(record, "登录", "fail", f"{exc.message}")
                    record["status"] = "failed"
                    record["error"] = exc.to_public()
                    return
                except Exception as exc:  # noqa: BLE001
                    await self._step(record, "登录", "fail", f"未预期错误：{exc}")
                    record["status"] = "failed"
                    record["error"] = {"code": "unexpected", "message": str(exc)[:300]}
                    return

                public = session.to_public()
                record["plan_type"] = public.get("plan_type", "")
                record["expires_at"] = public.get("expires_at", "")
                record["has_refresh_token"] = public.get("has_refresh_token", False)
                record["driver"] = public.get("driver", driver.name)
                if session.warnings:
                    await self._step(record, "换取 token", "warn", "；".join(session.warnings)[:300])

                try:
                    item, payloads = build_all(
                        {
                            "access_token": session.access_token,
                            "id_token": session.id_token,
                            "refresh_token": session.refresh_token,
                            "session_token": session.session_token,
                            "email": session.email or account.email,
                            "account_id": session.account_id,
                            "plan_type": session.plan_type,
                        },
                        account.email,
                        account.note,
                    )
                except Exception as exc:  # noqa: BLE001
                    await self._step(record, "生成文件", "fail", f"格式组装失败：{exc}")
                    record["status"] = "failed"
                    record["error"] = {"code": "format_failed", "message": str(exc)[:300]}
                    return

                items.append(item)
                # 放到 artifacts：前端轮询只会拿到 accounts 的副本，删不到这里
                job.artifacts[index] = {"item": item, "payloads": payloads}
                record["status"] = "ok"
                await self._step(
                    record,
                    "生成文件",
                    "ok",
                    f"套餐 {item['plan_type'] or 'unknown'}，expires_in {item['expires_in']}s",
                )
                # 不等全部账号跑完：这个账号的文件立即落盘，页面立刻能下载
                await self._write_account(job, index, record)
                await self._step(
                    record,
                    "生成文件",
                    "ok",
                    f"套餐 {item['plan_type'] or 'unknown'}，expires_in {item['expires_in']}s",
                )

        await asyncio.gather(*(handle(i, acc) for i, acc in enumerate(accounts)))
        job.timings["login"] = round(time.monotonic() - started_at, 2)

        emit_started = time.monotonic()
        await self._emit_files(job)
        job.timings["emit"] = round(time.monotonic() - emit_started, 2)


        if job.driver == "cdp":
            await self._rearm_browser()
        job.timings["total"] = round(time.monotonic() - started_at, 2)
        if any(a["status"] == "ok" for a in job.accounts):
            job.status = "done" if all(a["status"] == "ok" for a in job.accounts) else "partial"
        else:
            job.status = "failed"

    # ------------------------------------------------------------------ #

    async def run_convert(self, job: Job, payload: Any, email_hint: str = "") -> None:
        job.status = "running"
        job.touch()
        record: dict[str, Any] = {
            "line_no": 1,
            "email": email_hint,
            "masked_password": "",
            "status": "running",
            "plan_type": "",
            "steps": [],
            "files": [],
            "error": None,
            "expires_at": "",
            "has_refresh_token": False,
        }
        job.accounts = [record]
        await self._step(record, "解析", "ok", "本地格式转换，不联网")
        try:
            item = normalize_session(payload, email_hint)
        except Exception as exc:  # noqa: BLE001
            await self._step(record, "解析", "fail", f"无法识别输入：{exc}")
            record["status"] = "failed"
            record["error"] = {"code": "bad_input", "message": str(exc)[:300]}
            job.status = "failed"
            return

        from .session_formats import build_all as _build_all

        try:
            item, payloads = _build_all(payload, email_hint)
        except Exception as exc:  # noqa: BLE001
            await self._step(record, "生成文件", "fail", str(exc)[:300])
            record["status"] = "failed"
            record["error"] = {"code": "format_failed", "message": str(exc)[:300]}
            job.status = "failed"
            return

        record["email"] = item["email"] or email_hint
        record["plan_type"] = item["plan_type"]
        record["expires_at"] = item["expires_at"]
        record["has_refresh_token"] = bool(item["refresh_token"])
        job.artifacts[0] = {"item": item, "payloads": payloads}
        record["status"] = "ok"
        await self._step(record, "生成文件", "ok", f"套餐 {item['plan_type'] or 'unknown'}")
        await self._write_account(job, 0, record)
        await self._emit_files(job)
        job.status = "done"

    # ------------------------------------------------------------------ #

    async def _write_account(self, job: Job, index: int, record: dict[str, Any]) -> None:
        """单账号落盘：只写这个账号的文件，随登录完成即时可见。"""
        artifact = job.artifacts.get(index)
        if not artifact:
            return
        job_dir = self.settings.jobs_dir / job.id
        job_dir.mkdir(parents=True, exist_ok=True)
        item = artifact["item"]
        payloads = artifact["payloads"]

        for fmt in job.formats:
            if fmt not in payloads:
                continue
            data = payloads[fmt]
            if fmt == "sub2api":
                data = build_sub2api_document([item])
            name = account_filename(item["email"] or record["email"], fmt)
            path = write_json(unique_path(job_dir, name), data)
            _register_file(job, path, item["email"], record)
        await self._step(record, "整理", "ok", f"已生成 {len(record.get('files', []))} 个文件")

    async def _emit_files(self, job: Job) -> None:
        """收尾：合并件、summary、zip。单账号文件已在 _write_account 里写过。"""
        job_dir = self.settings.jobs_dir / job.id
        job_dir.mkdir(parents=True, exist_ok=True)
        ok_records = [
            (index, account)
            for index, account in enumerate(job.accounts)
            if account.get("status") == "ok" and index in job.artifacts
        ]

        merge_started = time.monotonic()
        if "sub2api" in job.formats and len(ok_records) > 1:
            merged = build_sub2api_document([job.artifacts[i]["item"] for i, _ in ok_records])
            merged_name = "sub2api-merged.json"
            path = write_json(unique_path(job_dir, merged_name), merged)
            # 合并件只登记一次，避免 zip 里出现同名条目
            _register_file(job, path, "合并", None, add_to_record=False)
            for _index, record in ok_records:
                if path.name not in record["files"]:
                    record["files"].append(path.name)
        job.timings["merge"] = round(time.monotonic() - merge_started, 2)

        meta_started = time.monotonic()
        summary = {
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "driver": job.driver,
            "kind": job.kind,
            "formats": job.formats,
            "accounts": [
                {
                    "email": a.get("email"),
                    "plan_type": a.get("plan_type"),
                    "expires_at": a.get("expires_at"),
                    "has_refresh_token": a.get("has_refresh_token"),
                    "status": a.get("status"),
                    "seconds": a.get("seconds"),
                    "files": list(a.get("files", [])),
                }
                for a in job.accounts
            ],
        }
        summary_path = write_json(job_dir / "summary.json", summary)
        _register_file(job, summary_path, "", None, add_to_record=False)
        job.timings["meta"] = round(time.monotonic() - meta_started, 2)

        zip_started = time.monotonic()
        existing = [job_dir / f["name"] for f in job.files if (job_dir / f["name"]).exists() and f["name"] != "bundle.zip"]
        if len(existing) > 1:
            zip_path = make_zip(job_dir / "bundle.zip", existing, job_dir)
            job.zip_name = zip_path.name
        job.timings["zip"] = round(time.monotonic() - zip_started, 2)
        job.touch()

    async def _rearm_browser(self) -> None:
        """CDP 任务收尾：浏览器若已退出，提前拉起来，下一个任务不用等。"""
        try:
            from .browser_launcher import ensure_chrome

            profile = getattr(self.settings, "chrome_profile", "") or str(self.settings.data_dir / "chrome-profile")
            await asyncio.to_thread(ensure_chrome, self.settings.browser_cdp, profile)
        except Exception:  # noqa: BLE001
            pass

    async def _step(self, record: dict[str, Any], name: str, status: str, detail: str = "") -> None:
        steps = record.setdefault("steps", [])
        for step in steps:
            if step["name"] == name and step["status"] in {"ok", "fail"}:
                step.update({"status": status, "detail": detail, "ts": _now()})
                return
            if step["name"] == name:
                step.update({"status": status, "detail": detail, "ts": _now()})
                return
        steps.append({"name": name, "status": status, "detail": detail, "ts": _now()})

    async def _pace(self) -> None:
        """两次登录之间保持最小间隔，降低风控概率。"""
        interval = self.settings.min_interval
        if interval <= 0:
            return
        async with self._pace_lock:
            wait = interval - (time.monotonic() - self._last_login)
            if wait > 0:
                await asyncio.sleep(wait)
            self._last_login = time.monotonic()


__all__ = ["JobRunner", "FORMATS", "json_bytes", "safe_filename"]
