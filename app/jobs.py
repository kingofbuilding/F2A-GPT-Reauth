"""内存任务存储：任务结果只在内存与任务目录里，过期自动销毁。"""

from __future__ import annotations

import asyncio
import pathlib
import secrets
import shutil
import time
from dataclasses import dataclass, field
from typing import Any

STEP_NAMES = ("解析", "建立会话", "登录", "2FA", "换取 token", "生成文件", "整理")


@dataclass
class Job:
    id: str
    kind: str
    owner: str
    formats: list[str]
    created: float = field(default_factory=time.time)
    updated: float = field(default_factory=time.time)
    status: str = "queued"  # queued / running / done / failed / partial
    accounts: list[dict[str, Any]] = field(default_factory=list)
    files: list[dict[str, Any]] = field(default_factory=list)
    zip_name: str = ""
    error: str = ""
    driver: str = ""
    # 生成文件用的素材（item/payloads），与对外展示的 accounts 分离，轮询动不到
    artifacts: dict[int, dict[str, Any]] = field(default_factory=dict)
    # 分段耗时（秒），用于定位「明明登录很快，怎么生成文件那么久」
    timings: dict[str, float] = field(default_factory=dict)

    def touch(self) -> None:
        self.updated = time.time()

    def public(self, include_files: bool = True) -> dict[str, Any]:
        done = sum(1 for a in self.accounts if a.get("status") == "ok")
        failed = sum(1 for a in self.accounts if a.get("status") == "failed")
        payload: dict[str, Any] = {
            "id": self.id,
            "kind": self.kind,
            "status": self.status,
            "driver": self.driver,
            "formats": self.formats,
            "created": self.created,
            "updated": self.updated,
            "error": self.error,
            "counts": {"total": len(self.accounts), "ok": done, "failed": failed},
            # 只给副本：之前直接把 self.accounts 交给调用方，前端轮询时
            # _public_job 会 pop 掉 _payloads，把待生成文件的素材一起删了。
            "accounts": [
                {k: v for k, v in acc.items() if not str(k).startswith("_")}
                for acc in self.accounts
            ],
            "zip": self.zip_name,
            "timings": dict(self.timings),
        }
        if include_files:
            payload["files"] = self.files
        return payload


class JobStore:
    def __init__(self, ttl: int) -> None:
        self.ttl = ttl
        self._jobs: dict[str, Job] = {}
        self._lock = asyncio.Lock()

    def create(self, kind: str, owner: str, formats: list[str], driver: str) -> Job:
        job = Job(id=secrets.token_hex(8), kind=kind, owner=owner, formats=formats, driver=driver)
        self._jobs[job.id] = job
        return job

    def get(self, job_id: str) -> Job | None:
        job = self._jobs.get(job_id)
        if job and time.time() - job.updated > self.ttl:
            self.drop(job_id)
            return None
        return job

    def drop(self, job_id: str) -> None:
        self._jobs.pop(job_id, None)

    def active_for_owner(self, owner: str) -> int:
        return sum(1 for job in self._jobs.values() if job.owner == owner and job.status in {"queued", "running"})

    def prune(self, jobs_dir: pathlib.Path) -> int:
        now = time.time()
        removed = 0
        for job_id, job in list(self._jobs.items()):
            if now - job.updated > self.ttl:
                self._jobs.pop(job_id, None)
                shutil.rmtree(jobs_dir / job_id, ignore_errors=True)
                removed += 1
        # 磁盘上残留的孤儿目录也清掉
        if jobs_dir.exists():
            for path in jobs_dir.iterdir():
                if not path.is_dir():
                    continue
                try:
                    if now - path.stat().st_mtime > self.ttl:
                        shutil.rmtree(path, ignore_errors=True)
                except OSError:
                    continue
        return removed

    def __len__(self) -> int:
        return len(self._jobs)
