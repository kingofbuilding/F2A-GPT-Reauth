"""IMAP 收信取验证码：给「只给邮箱验证码」的账号用。

只在本地读信，不落地、不转发、不写日志。默认关闭，配了才生效：

    REAUTH_IMAP_HOST=imap.mail.me.com      # iCloud；Gmail 用 imap.gmail.com
    REAUTH_IMAP_PORT=993
    REAUTH_IMAP_USER=you@example.com
    REAUTH_IMAP_PASSWORD=xxxx-xxxx-xxxx-xxxx   # iCloud 的 App 专用密码，不是登录密码

提取规则刻意保守：优先取「code/验证码/verification」附近 6 位数字，
其次取正文里最后一个独立 6 位数字，避免把时间戳、订单号当验证码。
"""

from __future__ import annotations

import email
import imaplib
import re
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.header import decode_header, make_header
from email.message import Message
from typing import Iterable

CODE_RE = re.compile(r"(?<!\d)(\d{6})(?!\d)")
SENDER_HINTS = ("openai", "noreply", "chatgpt")
SUBJECT_HINTS = ("code", "验证码", "verif", "login", "sign-in", "sign in")


@dataclass(frozen=True)
class MailConfig:
    host: str
    port: int = 993
    user: str = ""
    password: str = ""
    mailbox: str = "INBOX"

    @property
    def ready(self) -> bool:
        return bool(self.host and self.user and self.password)


def _decode(value: str | None) -> str:
    if not value:
        return ""
    try:
        return str(make_header(decode_header(value)))
    except Exception:  # noqa: BLE001
        return str(value)


def message_to_text(message: Message) -> str:
    """只取 text/plain 与 text/html 的可读文本，附件忽略。"""
    chunks: list[str] = []
    if message.is_multipart():
        for part in message.walk():
            ctype = part.get_content_type()
            if ctype not in {"text/plain", "text/html"}:
                continue
            try:
                payload = part.get_payload(decode=True) or b""
                charset = part.get_content_charset() or "utf-8"
                chunks.append(payload.decode(charset, "ignore"))
            except Exception:  # noqa: BLE001
                continue
    else:
        try:
            payload = message.get_payload(decode=True) or b""
            chunks.append(payload.decode(message.get_content_charset() or "utf-8", "ignore"))
        except Exception:  # noqa: BLE001
            pass
    text = "\n".join(chunks)
    # HTML 里 <style>/<script> 会带一堆数字，先剥掉
    text = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", text)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    return text


def extract_code(text: str) -> str:
    """从正文里挑一个最像验证码的 6 位数字。"""
    raw = str(text or "")
    lowered = raw.lower()
    best = ""
    for match in CODE_RE.finditer(raw):
        window = lowered[max(0, match.start() - 120) : match.end() + 120]
        if any(hint in window for hint in ("code", "验证码", "verif", "otp", "one-time")):
            best = match.group(1)
    if best:
        return best
    matches = CODE_RE.findall(raw)
    return matches[-1] if matches else ""


def looks_relevant(message: Message) -> bool:
    sender = _decode(message.get("From")).lower()
    subject = _decode(message.get("Subject")).lower()
    if any(hint in sender for hint in SENDER_HINTS):
        return True
    return any(hint in subject for hint in SUBJECT_HINTS)


def _imap_date(moment: datetime) -> str:
    return moment.strftime("%d-%b-%Y")


class ImapCodeFetcher:
    """轮询收件箱，等一封新的 OpenAI 验证码邮件。"""

    def __init__(self, config: MailConfig) -> None:
        self.config = config
        self.last_error = ""

    def _connect(self) -> imaplib.IMAP4_SSL:
        client = imaplib.IMAP4_SSL(self.config.host, self.config.port, timeout=30)
        client.login(self.config.user, self.config.password)
        return client

    def _recent_uids(self, client: imaplib.IMAP4_SSL, since: datetime, limit: int = 12) -> list[bytes]:
        client.select(self.config.mailbox, readonly=True)
        # SINCE 只到天，够用；再按 Date 精确过滤
        typ, data = client.uid("search", None, f'(SINCE "{_imap_date(since)}")')
        if typ != "OK":
            return []
        uids = (data[0] or b"").split()
        return uids[-limit:]

    def fetch_code_once(self, since_ts: float) -> str:
        """扫一遍收件箱，返回找到的验证码（可能为空）。"""
        since = datetime.fromtimestamp(since_ts, tz=timezone.utc).replace(tzinfo=None) - timedelta(minutes=2)
        client = self._connect()
        try:
            for uid in reversed(self._recent_uids(client, since)):
                typ, payload = client.uid("fetch", uid, "(RFC822)")
                if typ != "OK" or not payload or not isinstance(payload[0], tuple):
                    continue
                message = email.message_from_bytes(payload[0][1])
                if not looks_relevant(message):
                    continue
                code = extract_code(message_to_text(message))
                if code:
                    return code
            return ""
        finally:
            try:
                client.logout()
            except Exception:  # noqa: BLE001
                pass

    def wait_for_code(self, since_ts: float, timeout: float = 120.0, interval: float = 4.0) -> str:
        deadline = time.monotonic() + max(10.0, timeout)
        while time.monotonic() < deadline:
            try:
                code = self.fetch_code_once(since_ts)
            except Exception as exc:  # noqa: BLE001
                self.last_error = f"{type(exc).__name__}: {exc}"
                code = ""
            if code:
                return code
            time.sleep(interval)
        return ""


def candidates(texts: Iterable[str]) -> str:
    for text in texts:
        code = extract_code(text)
        if code:
            return code
    return ""
