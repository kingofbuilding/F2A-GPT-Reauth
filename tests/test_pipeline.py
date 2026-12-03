from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from app.config import Settings
from unittest import mock

from app.drivers.mock import MockDriver
from app.jobs import Job, JobStore
from app.runner import JobRunner
from app.account_parser import parse_text
from app.session_formats import FORMATS


def make_settings(tmp: Path) -> Settings:
    return Settings(data_dir=tmp, driver="mock", concurrency=2, min_interval=0)


TEXT = "\n".join(
    [
        "alpha@example.com----pwdA----JBSWY3DPEHPK3PXP",
        "beta@example.com----pwdB----KRSXG5CTMVRXEZLU",
        "# 注释行会被忽略",
        "bad-line-without-fields",
    ]
)


class PollingMockDriver(MockDriver):
    """登录过程中模拟前端轮询：每跑一个账号就取一次 public()。"""

    probe_job = None

    async def login(self, email, password, secret, report=None):
        if self.probe_job is not None:
            self.probe_job.public()  # 关键：这一步以前会把 _payloads 删掉
        return await super().login(email, password, secret, report)


class PublicSnapshotTest(unittest.TestCase):
    def test_public_does_not_strip_internals(self) -> None:
        job = Job(id="x", kind="relogin", owner="o", formats=["cpa"])
        job.accounts = [{"email": "a@b.com", "_payloads": {"cpa": {}}, "_item": {}, "steps": []}]
        payload = job.public()
        self.assertNotIn("_payloads", payload["accounts"][0])
        self.assertIn("_payloads", job.accounts[0])  # 原对象不能被改


class PipelineTest(unittest.TestCase):
    def test_relogin_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as raw_tmp:
            tmp = Path(raw_tmp)
            settings = make_settings(tmp)
            store = JobStore(ttl=600)
            runner = JobRunner(store, settings)
            job = store.create("relogin", owner="test", formats=list(FORMATS), driver="mock")
            accounts, errors = parse_text(TEXT)
            self.assertEqual(len(accounts), 2)
            self.assertEqual(len(errors), 1)

            asyncio.run(runner.run_relogin(job, accounts))

            public = job.public()
            self.assertEqual(public["status"], "done")
            self.assertEqual(public["counts"], {"total": 2, "ok": 2, "failed": 0})
            job_dir = settings.jobs_dir / job.id
            self.assertTrue((job_dir / "summary.json").exists())
            self.assertTrue((job_dir / "sub2api-merged.json").exists())
            self.assertTrue((job_dir / "bundle.zip").exists())

            merged = json.loads((job_dir / "sub2api-merged.json").read_text(encoding="utf-8"))
            self.assertEqual(len(merged["accounts"]), 2)
            self.assertEqual(merged["accounts"][0]["platform"], "openai")

            cpa = json.loads((job_dir / "alpha@example.com.cpa.json").read_text(encoding="utf-8"))
            self.assertEqual(cpa["type"], "codex")
            self.assertEqual(cpa["email"], "alpha@example.com")

            with zipfile.ZipFile(job_dir / "bundle.zip") as archive:
                names = archive.namelist()
            self.assertIn("summary.json", names)
            self.assertGreaterEqual(len(names), 2 * len(FORMATS))
            self.assertTrue(all(a["status"] == "ok" for a in job.accounts))
            self.assertTrue(all(a["steps"] for a in job.accounts))

    def test_files_survive_polling(self) -> None:
        """回归：轮询把 _payloads 删掉，导致只有最后一个账号出文件。"""
        with tempfile.TemporaryDirectory() as raw_tmp:
            tmp = Path(raw_tmp)
            settings = make_settings(tmp)
            store = JobStore(ttl=600)
            runner = JobRunner(store, settings)
            job = store.create("relogin", owner="test", formats=["cpa"], driver="mock")

            driver = PollingMockDriver(settings)
            driver.probe_job = job
            with mock.patch("app.runner.get_driver", return_value=driver):
                accounts, _ = parse_text("a@example.com----p----JBSWY3DPEHPK3PXP\nb@example.com----p----KRSXG5CTMVRXEZLU")
                asyncio.run(runner.run_relogin(job, accounts))

            self.assertEqual(job.status, "done")
            for account in job.accounts:
                self.assertTrue(account["files"], f"{account['email']} 没有产物")
            names = {f["name"] for f in job.files}
            self.assertIn("a@example.com.cpa.json", names)
            self.assertIn("b@example.com.cpa.json", names)
            self.assertTrue((settings.jobs_dir / job.id / "a@example.com.cpa.json").exists())

    def test_convert_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as raw_tmp:
            tmp = Path(raw_tmp)
            settings = make_settings(tmp)
            store = JobStore(ttl=600)
            runner = JobRunner(store, settings)
            job = store.create("convert", owner="test", formats=["codex", "cpa"], driver="local")

            asyncio.run(
                runner.run_convert(
                    job,
                    {
                        "accessToken": "eyJhbGciOiJub25lIn0.eyJleHAiOjk5OTk5OTk5OTl9.",
                        "user": {"email": "conv@example.com"},
                    },
                )
            )
            self.assertEqual(job.status, "done")
            self.assertTrue((settings.jobs_dir / job.id / "conv@example.com.codex.json").exists())

    def test_convert_bad_input(self) -> None:
        with tempfile.TemporaryDirectory() as raw_tmp:
            settings = make_settings(Path(raw_tmp))
            store = JobStore(ttl=600)
            runner = JobRunner(store, settings)
            job = store.create("convert", owner="test", formats=["cpa"], driver="local")
            asyncio.run(runner.run_convert(job, {"nope": True}))
            self.assertEqual(job.status, "failed")
            self.assertEqual(job.accounts[0]["error"]["code"], "bad_input")


if __name__ == "__main__":
    unittest.main()
