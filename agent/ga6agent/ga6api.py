"""Minimal GA6 client for the three question 2 endpoints (status, submit). No redirects are followed."""
from __future__ import annotations

import json
import urllib.error
import urllib.request

from .config import Settings


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # block every 3xx before it is followed
        return None


_opener = urllib.request.build_opener(NoRedirect)


class GA6Error(Exception):
    def __init__(self, msg: str, status: int | None = None):
        super().__init__(msg)
        self.status = status

    @property
    def auth_problem(self) -> bool:
        return self.status in (401, 403)


def _request(req: urllib.request.Request, timeout: float) -> dict:
    try:
        with _opener.open(req, timeout=timeout) as r:
            body = r.read().decode("utf-8", "replace")
            status = r.status
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace") if e.fp else ""
        if 300 <= e.code < 400:
            raise GA6Error(f"blocked redirect ({e.code})", e.code) from None
        try:
            msg = json.loads(body).get("error") or body[:200]
        except Exception:
            msg = body[:200]
        raise GA6Error(f"HTTP {e.code}: {msg}", e.code) from None
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise GA6Error(f"network error: {getattr(e, 'reason', e)}") from None
    try:
        return json.loads(body)
    except json.JSONDecodeError:
        raise GA6Error(f"non-JSON reply (HTTP {status}): {body[:120]}", status) from None


def status(s: Settings, timeout: float = 20) -> dict:
    req = urllib.request.Request(s.status_url, headers={"Cache-Control": "no-store", "User-Agent": "ga6agent/1.0"})
    return _request(req, timeout)


def submit(s: Settings, permalink: str, timeout: float = 90) -> dict:
    body = json.dumps({"email": s.email, "quizSign": s.quiz_sign, "url": permalink}).encode()
    req = urllib.request.Request(s.submit_url, data=body, method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "ga6agent/1.0"})
    return _request(req, timeout)


# ---- tolerant parsing of the status reply (the first agent missed a window by parsing it too strictly) ----
def is_active(st: dict) -> bool:
    a = st.get("active")
    if isinstance(a, bool):
        return a
    if isinstance(a, (int, float)):
        return a != 0
    return isinstance(a, str) and a.strip().lower() in ("true", "1", "yes", "open", "active")


def deadline_epoch(st: dict) -> float | None:
    import datetime
    d = st.get("deadline")
    try:
        if isinstance(d, (int, float)) or (isinstance(d, str) and d.strip().replace(".", "", 1).isdigit()):
            v = float(d)
            return v / 1000 if v > 1e11 else v
        if isinstance(d, str) and d:
            return datetime.datetime.fromisoformat(d.replace("Z", "+00:00")).timestamp()
    except Exception:
        return None
    return None


def score(st: dict) -> float:
    try:
        return float(st.get("score") or 0)
    except (TypeError, ValueError):
        return 0.0
