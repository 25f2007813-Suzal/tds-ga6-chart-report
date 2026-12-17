"""Atomic JSON state store + single-process lock + redacting JSON-lines logger."""
from __future__ import annotations

import fcntl
import json
import os
import time
from pathlib import Path

from .redaction import SecretRedactor


class StateStore:
    def __init__(self, path: Path):
        self.path = path
        self.data: dict = {"windows": {}, "lifetime": {"checks": 0, "failed_checks": 0, "submissions": 0}}
        if path.exists():
            try:
                self.data.update(json.loads(path.read_text()))
            except Exception:
                pass

    def window(self, key: str) -> dict:
        return self.data["windows"].setdefault(key, {"tried": [], "submits": [], "completed": False, "attempts": 0})

    def save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=1))
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)


class ProcessLock:
    """Only one agent instance per machine (flock)."""

    def __init__(self, path: Path):
        self.path = path
        self.fh = None

    def __enter__(self):
        self.fh = open(self.path, "w")
        try:
            fcntl.flock(self.fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit("another ga6agent is already running")
        self.fh.write(str(os.getpid()))
        self.fh.flush()
        return self

    def __exit__(self, *exc):
        fcntl.flock(self.fh, fcntl.LOCK_UN)
        self.fh.close()


class Log:
    """Single-line JSON log, redacted before it is written or printed."""

    def __init__(self, path: Path | None, redactor: SecretRedactor, echo: bool = True):
        self.path, self.r, self.echo = path, redactor, echo

    def __call__(self, event: str, **fields) -> None:
        rec = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "event": event, **fields}
        line = self.r.redact(json.dumps(rec, default=str, ensure_ascii=False), limit=4000)
        if self.path:
            with open(self.path, "a") as f:
                f.write(line + "\n")
        if self.echo:
            print(line, flush=True)
