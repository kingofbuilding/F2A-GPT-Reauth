"""账号行解析：`邮箱----密码----2fa`，并容忍多种分隔符与多余列。"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .totp import extract_secret, normalize_secret

# 宽松邮箱判定：只要 1 个以上 @、无空白、最后一段带点且顶级域 >=2 位。
# 真实世界存在 local@domain@host.tld 这种多 @ 地址（临时邮箱/转发域），
# 严格 RFC 正则会把它们整行判死。
EMAIL_RE = re.compile(r"^[^\s@|]+(@[^\s@|]+)+\.[A-Za-z0-9\-]{2,}$")
# 常见 base32 密钥形态：16 位以上 A-Z2-7，中间允许空格分组
SECRET_RE = re.compile(r"^[A-Z2-7][A-Z2-7 =]{14,}$")


@dataclass
class Account:
    line_no: int
    raw: str
    email: str
    password: str
    secret: str = ""
    note: str = ""
    extra: list[str] = field(default_factory=list)

    @property
    def display(self) -> str:
        return self.email or f"第 {self.line_no} 行"

    @property
    def masked_password(self) -> str:
        if len(self.password) <= 2:
            return "*" * len(self.password)
        return self.password[0] + "*" * (len(self.password) - 2) + self.password[-1]

    def to_public(self) -> dict:
        return {"line_no": self.line_no, "email": self.email, "has_password": bool(self.password), "has_2fa": bool(self.secret)}


class ParseError(ValueError):
    def __init__(self, line_no: int, message: str, raw: str = "") -> None:
        super().__init__(message)
        self.line_no = line_no
        self.message = message
        self.raw = raw


def looks_like_email(value: str) -> bool:
    text = str(value or "").strip()
    if not text or any(ch.isspace() for ch in text) or "|" in text:
        return False
    if "@" not in text:
        return False
    local, _, domain = text.rpartition("@")
    if not local or not domain:
        return False
    return "." in domain and not domain.endswith(".") and len(domain.rsplit(".", 1)[-1]) >= 2


def _split_fields(line: str) -> list[str]:
    """分隔符优先级：多次 `-` > `|` > 制表符 > 空白列。"""
    if re.search(r"-{2,}", line):
        parts = re.split(r"\s*-{2,}\s*", line)
    elif "|" in line:
        parts = line.split("|")
    elif "\t" in line:
        parts = line.split("\t")
    else:
        parts = line.split()
    return [p.strip() for p in parts]


def _secret_like(value: str) -> bool:
    text = str(value or "").strip()
    if not text:
        return False
    if text.lower().startswith(("otpauth://", "otpauth:")) or "secret=" in text.lower():
        return bool(extract_secret(text))
    compact = normalize_secret(text)
    return bool(compact) and len(compact) >= 16 and bool(SECRET_RE.match(compact))


def parse_line(line: str, line_no: int = 1) -> Account:
    raw = str(line or "").strip()
    if not raw:
        raise ParseError(line_no, "空行", raw)
    if raw.startswith("#") or raw.startswith("//"):
        raise ParseError(line_no, "注释行", raw)

    fields = _split_fields(raw)
    fields = [f for f in fields if f]
    if len(fields) < 2:
        raise ParseError(line_no, "字段不足，至少需要 `邮箱----密码`", raw)
    if len(fields) < 3:
        raise ParseError(line_no, "缺少 2FA 密钥，格式应为 `邮箱----密码----2fa`", raw)

    if looks_like_email(fields[0]):
        email_index = 0
    else:
        email_index = next((i for i, f in enumerate(fields) if looks_like_email(f)), None)
    if email_index is None:
        raise ParseError(line_no, f"找不到合法邮箱：{fields[0][:32]}", raw)
    email = fields[email_index].lower()

    rest = [f for i, f in enumerate(fields) if i != email_index]
    if not rest:
        raise ParseError(line_no, "缺少密码", raw)

    # 从右往左找 2FA 列：这样密码里含 `-`、或多出一列备注都不会错位
    secret_at = -1
    for index in range(len(rest) - 1, 0, -1):
        if _secret_like(rest[index]):
            secret_at = index
            break
    if secret_at < 0:
        raise ParseError(line_no, "找不到 2FA 密钥列（16 位以上 base32 或 otpauth:// 链接）", raw)

    secret = normalize_secret(extract_secret(rest[secret_at]))
    middle = rest[:secret_at]
    password = "----".join(middle) if len(middle) > 1 else middle[0]
    if not password:
        raise ParseError(line_no, "密码为空", raw)
    note = rest[secret_at + 1] if len(rest) > secret_at + 1 else ""
    extras = rest[secret_at + 2 :]

    return Account(line_no=line_no, raw=raw, email=email, password=password, secret=secret, note=note, extra=extras)


def parse_text(text: str) -> tuple[list[Account], list[ParseError]]:
    accounts: list[Account] = []
    errors: list[ParseError] = []
    seen: set[str] = set()
    for index, line in enumerate(str(text or "").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            account = parse_line(line, index)
        except ParseError as exc:
            if exc.message in {"空行", "注释行"}:
                continue
            errors.append(exc)
            continue
        if account.email in seen:
            errors.append(ParseError(index, f"邮箱重复：{account.email}", line))
            continue
        seen.add(account.email)
        accounts.append(account)
    return accounts, errors
