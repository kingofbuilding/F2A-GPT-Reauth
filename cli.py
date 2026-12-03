"""命令行入口：不启服务也能登录 / 转换。

    python cli.py login --line "a@b.com----pwd----SECRET" --format cpa,sub2api --driver mock
    python cli.py login --file accounts.txt --format all --out ./out
    python cli.py convert --input session.json --format all --out ./out
"""

from __future__ import annotations

import argparse
import asyncio
import json
import pathlib
import sys
from typing import Any

from app.account_parser import ParseError, parse_line, parse_text
from app.config import SETTINGS, Settings
from app.drivers import DriverError, StepReporter, get_driver
from app.exporter import account_filename, write_json
from app.session_formats import FORMATS, build_all, build_sub2api_document, normalize_session, session_from_any


def _formats(raw: str) -> list[str]:
    text = (raw or "all").strip().lower()
    if text in {"all", "*"}:
        return list(FORMATS)
    picked = [item.strip() for item in text.split(",") if item.strip()]
    unknown = [item for item in picked if item not in FORMATS]
    if unknown:
        raise SystemExit(f"未知格式：{', '.join(unknown)}；可选 {', '.join(FORMATS)}")
    return picked or list(FORMATS)


def _emit(name: str, status: str, detail: str) -> None:
    mark = {"ok": "✓", "fail": "✗", "warn": "!", "run": "·"}.get(status, " ")
    print(f"    [{mark}] {name}{(' — ' + detail) if detail else ''}")


def cmd_convert(args: argparse.Namespace) -> int:
    out_dir = pathlib.Path(args.out).expanduser()
    out_dir.mkdir(parents=True, exist_ok=True)
    raw = pathlib.Path(args.input).read_text(encoding="utf-8") if args.input else args.json
    if not raw:
        raise SystemExit("需要 --input 文件或 --json 字符串")
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"JSON 解析失败：{exc}") from exc

    try:
        session = session_from_any(payload, args.email)
        item, payloads = build_all(session, args.email)
    except Exception as exc:  # noqa: BLE001
        raise SystemExit(f"转换失败：{exc}") from exc

    written = []
    for fmt in _formats(args.format):
        data = payloads[fmt]
        if fmt == "sub2api":
            data = build_sub2api_document([item])
        path = write_json(out_dir / account_filename(item["email"] or "account", fmt), data)
        written.append(path)

    print(f"账号：{item['email'] or '(unknown)'}  套餐：{item['plan_type'] or 'unknown'}")
    print(f"过期：{item['expires_at'] or 'unknown'}  RT：{'有' if item['refresh_token'] else '无'}")
    for path in written:
        print(f"  -> {path}")
    return 0


async def _login_one(line: str, line_no: int, out_dir: pathlib.Path, formats: list[str], args: Any) -> bool:
    try:
        account = parse_line(line, line_no)
    except ParseError as exc:
        print(f"  [✗] 第 {line_no} 行解析失败：{exc.message}")
        return False

    settings = Settings()
    if args.driver:
        object.__setattr__(settings, "driver", args.driver)
    driver = get_driver(settings)
    print(f"\n[{account.email}] 驱动={driver.name}")
    reporter = StepReporter(_emit)
    try:
        session = await asyncio.wait_for(
            driver.login(account.email, account.password, account.secret, reporter),
            timeout=settings.timeout,
        )
    except asyncio.TimeoutError:
        print("  [✗] 登录超时")
        return False
    except DriverError as exc:
        print(f"  [✗] {exc.code}: {exc.message}")
        if exc.detail:
            print(f"      {exc.detail[:300]}")
        return False
    except Exception as exc:  # noqa: BLE001
        print(f"  [✗] 未预期错误：{exc}")
        return False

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
    for fmt in formats:
        data = payloads[fmt]
        if fmt == "sub2api":
            data = build_sub2api_document([item])
        path = write_json(out_dir / account_filename(item["email"] or account.email, fmt), data)
        print(f"  -> {path}")
    if session.warnings:
        print("  ! " + "；".join(session.warnings))
    return True


async def cmd_login(args: argparse.Namespace) -> int:
    out_dir = pathlib.Path(args.out).expanduser()
    out_dir.mkdir(parents=True, exist_ok=True)
    formats = _formats(args.format)

    if args.file:
        text = pathlib.Path(args.file).read_text(encoding="utf-8")
        accounts, errors = parse_text(text)
        for err in errors:
            print(f"  [✗] 第 {err.line_no} 行：{err.message}")
        if not accounts:
            raise SystemExit("没有可处理的账号")
        results = []
        for index, account in enumerate(accounts, start=1):
            results.append(await _login_one(account.raw, account.line_no, out_dir, formats, args))
            if index < len(accounts) and args.interval:
                await asyncio.sleep(args.interval)
        ok = sum(1 for r in results if r)
        print(f"\n完成 {ok}/{len(results)}")
        return 0 if ok else 1

    if not args.line:
        raise SystemExit("需要 --line 或 --file")
    ok = await _login_one(args.line, 1, out_dir, formats, args)
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="reauth", description="协议重登 / 本地格式转换")
    sub = parser.add_subparsers(dest="command", required=True)

    login = sub.add_parser("login", help="协议登录并产出文件")
    login.add_argument("--line", help="单行账号：邮箱----密码----2fa")
    login.add_argument("--file", help="账号文件，一行一个")
    login.add_argument("--format", default="all", help="cpa,sub2api,cockpit,9router,codex,axonhub 或 all")
    login.add_argument("--out", default="./out", help="输出目录")
    login.add_argument("--driver", choices=["protocol", "cdp", "browser", "mock"], help="覆盖 REAUTH_DRIVER")
    login.add_argument("--interval", type=float, default=SETTINGS.min_interval, help="多账号之间的间隔秒数")
    login.set_defaults(func=lambda a: asyncio.run(cmd_login(a)))

    convert = sub.add_parser("convert", help="本地 JSON 转格式")
    convert.add_argument("--input", help="输入 json 文件")
    convert.add_argument("--json", help="直接传 json 字符串")
    convert.add_argument("--email", default="", help="邮箱提示（缺失时用于命名）")
    convert.add_argument("--format", default="all", help="目标格式，逗号分隔或 all")
    convert.add_argument("--out", default="./out", help="输出目录")
    convert.set_defaults(func=cmd_convert)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except DriverError as exc:
        print(f"{exc.code}: {exc.message}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
