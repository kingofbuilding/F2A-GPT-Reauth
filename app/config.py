"""集中配置：全部走环境变量，默认值面向「本机单机自用」。"""

from __future__ import annotations

import os
import pathlib
import secrets as _secrets
from dataclasses import dataclass, field

BASE_DIR = pathlib.Path(__file__).resolve().parent.parent


def _env_str(name: str, default: str = "") -> str:
    return str(os.getenv(name, default) or "").strip()


def _env_int(name: str, default: int) -> int:
    try:
        return int(str(os.getenv(name, "")).strip())
    except (TypeError, ValueError):
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(str(os.getenv(name, "")).strip())
    except (TypeError, ValueError):
        return default


def _env_bool(name: str, default: bool = False) -> bool:
    raw = str(os.getenv(name, "")).strip().lower()
    if not raw:
        return default
    return raw in {"1", "true", "yes", "on"}


def _data_dir() -> pathlib.Path:
    raw = _env_str("REAUTH_DATA_DIR")
    path = pathlib.Path(raw) if raw else BASE_DIR / "data"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _signing_secret(data_dir: pathlib.Path) -> str:
    """未显式配置时自动生成并落盘，重启后前端旧令牌仍然有效。"""
    raw = _env_str("REAUTH_SIGNING_SECRET")
    if raw:
        return raw
    key_file = data_dir / "signing.key"
    if key_file.exists():
        value = key_file.read_text(encoding="utf-8").strip()
        if value:
            return value
    value = _secrets.token_hex(32)
    key_file.write_text(value, encoding="utf-8")
    try:  # 尽力收紧权限（POSIX 生效，Windows 忽略）
        key_file.chmod(0o600)
    except OSError:
        pass
    return value


@dataclass(frozen=True)
class Settings:
    # 出口代理：host:port:user:pass 或 http(s)/socks5 URL，空表示直连
    proxy: str = field(default_factory=lambda: _env_str("REAUTH_PROXY"))
    # 同时重登的账号数
    concurrency: int = field(default_factory=lambda: max(1, _env_int("REAUTH_CONCURRENCY", 2)))
    # 单次提交账号上限
    max_accounts: int = field(default_factory=lambda: max(1, _env_int("REAUTH_MAX_ACCOUNTS", 200)))
    # 同 IP 并行任务数
    max_jobs_per_ip: int = field(default_factory=lambda: max(1, _env_int("REAUTH_MAX_JOBS_PER_IP", 3)))
    # 两次登录之间的最小间隔（秒），防风控
    min_interval: float = field(default_factory=lambda: max(0.0, _env_float("REAUTH_MIN_INTERVAL_SECONDS", 3.0)))
    # 任务结果保留时间（秒）
    job_ttl: int = field(default_factory=lambda: max(60, _env_int("REAUTH_JOB_TTL_SECONDS", 21600)))
    # 接口与提交限流
    rate_limit_per_minute: int = field(default_factory=lambda: max(1, _env_int("REAUTH_RATE_LIMIT_PER_MINUTE", 120)))
    submit_limit_per_minute: int = field(default_factory=lambda: max(1, _env_int("REAUTH_SUBMIT_LIMIT_PER_MINUTE", 6)))
    # 登录驱动：protocol / browser / mock
    driver: str = field(default_factory=lambda: (_env_str("REAUTH_DRIVER", "protocol") or "protocol").lower())
    # TLS 指纹伪装（需 curl_cffi）；留空则用 httpx，指纹更像脚本
    impersonate: str = field(default_factory=lambda: _env_str("REAUTH_IMPERSONATE", "chrome136"))
    # 没拿到 refresh_token 时是否直接判失败（与参考实现一致：不交付短命文件）
    require_refresh_token: bool = field(default_factory=lambda: _env_bool("REAUTH_REQUIRE_REFRESH_TOKEN", True))
    # 授权 URL 是否使用扩展参数（originator / codex_cli_simplified_flow / api.connectors.*）
    oauth_extended: bool = field(default_factory=lambda: _env_bool("REAUTH_OAUTH_EXTENDED", False))
    # 登录入口：direct = 直接 auth.openai.com/oauth/authorize（实测不会触发邮箱验证）
    #           nextauth = 经 chatgpt.com/api/auth/signin/openai（旧路径，容易被要求验证邮箱）
    entry: str = field(default_factory=lambda: (_env_str("REAUTH_ENTRY", "direct") or "direct").lower())
    # IMAP 收码（只给「只允许邮箱验证码」的账号用；不配则跳过）
    imap_host: str = field(default_factory=lambda: _env_str("REAUTH_IMAP_HOST"))
    imap_port: int = field(default_factory=lambda: _env_int("REAUTH_IMAP_PORT", 993))
    imap_user: str = field(default_factory=lambda: _env_str("REAUTH_IMAP_USER"))
    imap_password: str = field(default_factory=lambda: _env_str("REAUTH_IMAP_PASSWORD"))
    imap_timeout: float = field(default_factory=lambda: max(15.0, _env_float("REAUTH_IMAP_TIMEOUT", 120.0)))
    # 浏览器驱动是否无头
    headless: bool = field(default_factory=lambda: _env_bool("REAUTH_HEADLESS", True))
    # CDP 驱动：附着本机 Chrome 的调试地址
    browser_cdp: str = field(default_factory=lambda: _env_str("REAUTH_BROWSER_CDP", "http://127.0.0.1:9222"))
    # CDP 驱动等待人工/自动完成登录的秒数
    browser_wait: int = field(default_factory=lambda: max(30, _env_int("REAUTH_BROWSER_WAIT", 240)))
    # CDP 实例的浏览器 profile（登录态持久化，任务间复用）
    chrome_profile: str = field(default_factory=lambda: _env_str("REAUTH_CHROME_PROFILE"))
    # 多开：逗号分隔的调试端点，数量即最大并发
    cdp_endpoints: str = field(default_factory=lambda: _env_str("REAUTH_CDP_ENDPOINTS"))
    # 单账号登录总超时（秒）
    timeout: float = field(default_factory=lambda: max(10.0, _env_float("REAUTH_LOGIN_TIMEOUT_SECONDS", 180.0)))
    # 展示用
    github_url: str = field(default_factory=lambda: _env_str("REAUTH_GITHUB_URL"))
    site_title: str = field(default_factory=lambda: _env_str("REAUTH_SITE_TITLE", "协议重登站"))
    data_dir: pathlib.Path = field(default_factory=_data_dir)
    signing_secret: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "signing_secret", _signing_secret(self.data_dir))

    @property
    def jobs_dir(self) -> pathlib.Path:
        path = self.data_dir / "jobs"
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def proxy_url(self) -> str:
        """把 host:port:user:pass 归一化成 httpx 能吃的 URL。"""
        raw = self.proxy
        if not raw:
            return ""
        if "://" in raw:
            return raw
        parts = raw.split(":")
        if len(parts) == 2:
            return f"http://{parts[0]}:{parts[1]}"
        if len(parts) == 4:
            host, port, user, password = parts
            return f"http://{user}:{password}@{host}:{port}"
        return raw


SETTINGS = Settings()
