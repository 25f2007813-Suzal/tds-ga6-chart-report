"""SecretRedactor: masks secrets in logs/AI prompts and fails closed before anything is published."""
from __future__ import annotations

import base64
import re
import urllib.parse

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
SIGN_RE = re.compile(r"v2\.\d{9,}\.[A-Za-z0-9%+/=_-]{16,}")
QUERY_RE = re.compile(r"(?i)\b(quizSign|token|sig|signature|auth|code|email|id_token)=([^&\s\"'<>]+)")
HOME_RE = re.compile(r"/home/[^/\s\"']+")
FORBIDDEN = (re.compile(r"(?i)quizSign"), re.compile(r"(?i)ds\.study\.iitm\.ac\.in"), re.compile(r"/questionData\?"), SIGN_RE)


class SecretLeak(Exception):
    pass


class SecretRedactor:
    def __init__(self, secrets: list[str] | None = None):
        self._values: list[str] = []
        for s in secrets or []:
            self.add(s)

    def add(self, value: str) -> None:
        if not value or len(value) < 4:
            return
        variants = {value, urllib.parse.quote(value, safe=""), urllib.parse.quote_plus(value),
                    urllib.parse.unquote(value), base64.b64encode(value.encode()).decode(),
                    base64.urlsafe_b64encode(value.encode()).decode()}
        if "@" in value:
            variants.add(value.split("@")[0])
        for v in variants:
            if v and len(v) >= 4 and v not in self._values:
                self._values.append(v)
        self._values.sort(key=len, reverse=True)

    def redact(self, text: str, limit: int | None = None) -> str:
        if not isinstance(text, str):
            text = str(text)
        for v in self._values:
            text = text.replace(v, "[REDACTED]")
        text = SIGN_RE.sub("[REDACTED-SIGN]", text)
        text = QUERY_RE.sub(lambda m: m.group(1) + "=[REDACTED]", text)
        text = EMAIL_RE.sub("[REDACTED-EMAIL]", text)
        text = HOME_RE.sub("~", text)
        return text[:limit] if limit else text  # redact BEFORE truncating

    def assert_no_secrets(self, text: str, where: str = "artifact") -> None:
        for v in self._values:
            if v in text:
                raise SecretLeak(f"secret value found in {where}")
        for rx in FORBIDDEN:
            if rx.search(text):
                raise SecretLeak(f"forbidden pattern {rx.pattern!r} found in {where}")
        if EMAIL_RE.search(text):
            raise SecretLeak(f"email address found in {where}")
