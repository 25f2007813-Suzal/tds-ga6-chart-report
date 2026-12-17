"""CLI.
  python -m ga6agent run        laptop: 30 s monotonic polling loop until GA6 closes (one instance only)
  python -m ga6agent once       GitHub Actions: one status check; handle the window if a chart is open
  python -m ga6agent status     print the current (redacted) status and exit
Environment: GA6_CHART_LINK (or ~/.config/tds-ga6-chart/link), GA6_DRY_RUN, GA6_AI_ENABLED, GA6_PUSH, GA6_RUNTIME_DIR.
"""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import time

from . import ga6api
from .config import ConfigError, load
from .orchestrator import handle_window
from .redaction import SecretRedactor
from .state import Log, ProcessLock, StateStore

HEARTBEAT_SECONDS = 1800
MAX_WINDOW_ATTEMPTS = 3


def notifier(enabled: bool):
    def notify(msg: str):
        if enabled:
            subprocess.run(["notify-send", "-u", "critical", "-a", "GA6 agent", "GA6 agent", msg], check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return notify


def check_once(s, store, redactor, log, notify) -> str:
    """Returns: inactive | active-handled | done | error"""
    store.data["lifetime"]["checks"] += 1
    try:
        st = ga6api.status(s)
    except ga6api.GA6Error as e:
        store.data["lifetime"]["failed_checks"] += 1
        log("status_failed", error=redactor.redact(str(e)), auth_problem=e.auth_problem)
        return "error-auth" if e.auth_problem else "error"
    active, score = ga6api.is_active(st), ga6api.score(st)
    if not active:
        return "inactive"
    key = str(st.get("deadline") or time.strftime("unknown-%Y%m%d%H"))
    win = store.window(key)
    if score >= 1 or win["completed"]:
        if not win["completed"]:
            win["completed"] = True
            store.save()
        return "done"
    dl = ga6api.deadline_epoch(st)
    if dl and dl - time.time() < 60:
        log("window_closing", seconds_left=int(dl - time.time()))
        return "inactive"
    if win["attempts"] >= MAX_WINDOW_ATTEMPTS:
        return "done"
    log("chart_open", deadline=st.get("deadline"), score=score, attempt=win["attempts"] + 1)
    notify("A chart is open - agent working on it.")
    try:
        res = handle_window(s, st, store, redactor, log, notify)
        log("window_result", result=res)
    except Exception as e:
        log("window_error", error=redactor.redact(repr(e), 800))
        notify("Agent hit an error on the open chart - it will retry.")
    store.save()
    return "active-handled"


def main(argv: list[str]) -> int:
    cmd = argv[1] if len(argv) > 1 else "run"
    try:
        s = load()
    except ConfigError as e:
        print(f"config error: {e}", file=sys.stderr)
        return 78
    s.ensure_dirs()
    redactor = SecretRedactor(s.secrets())
    in_actions = os.environ.get("GITHUB_ACTIONS") == "true"
    log = Log(None if in_actions else s.runtime_dir / "agent.log", redactor, echo=True)
    store = StateStore(s.runtime_dir / "state.json")
    notify = notifier(not in_actions)

    if cmd == "status":
        try:
            st = ga6api.status(s)
            print(redactor.redact(str({"active": ga6api.is_active(st), "score": ga6api.score(st), "deadline": st.get("deadline"), "history": st.get("history")})))
            return 0
        except ga6api.GA6Error as e:
            print(redactor.redact(str(e)), file=sys.stderr)
            return 1

    if cmd == "active":  # for the Actions workflow: prints true/false, no side effects
        try:
            st = ga6api.status(s)
            print("true" if ga6api.is_active(st) and ga6api.score(st) < 1 else "false")
        except ga6api.GA6Error as e:
            print("false")
            print(redactor.redact(str(e)), file=sys.stderr)
        return 0

    if cmd == "once":
        r = check_once(s, store, redactor, log, notify)
        log("once_done", outcome=r, dry_run=s.dry_run)
        store.save()
        return 0

    if cmd != "run":
        print(__doc__)
        return 2

    stop = {"flag": False}
    signal.signal(signal.SIGTERM, lambda *a: stop.update(flag=True))
    signal.signal(signal.SIGINT, lambda *a: stop.update(flag=True))
    with ProcessLock(s.runtime_dir / "agent.lock"):
        log("runner_started", pid=os.getpid(), poll_seconds=s.poll_seconds, dry_run=s.dry_run, ai=s.ai_enabled)
        nxt = time.monotonic()
        window = {"checks": 0, "ok": 0, "failed": 0, "started": time.time()}
        last_beat = time.monotonic()
        last_alert = 0.0
        while not stop["flag"] and time.time() < s.end_epoch:
            outcome = check_once(s, store, redactor, log, notify)
            window["checks"] += 1
            window["ok" if not outcome.startswith("error") else "failed"] += 1
            if outcome.startswith("error") and time.time() - last_alert > 3600:
                notify("Can't reach GA6 (or the saved link stopped working). See agent.log.")
                last_alert = time.time()
            if outcome != window.get("last_outcome"):
                log("check", outcome=outcome, checks_this_window=window["checks"])
                window["last_outcome"] = outcome
            if time.monotonic() - last_beat >= HEARTBEAT_SECONDS:
                exp = int((time.time() - window["started"]) / s.poll_seconds)
                log("heartbeat", checks=window["checks"], ok=window["ok"], failed=window["failed"], expected=exp,
                    status="Healthy" if window["failed"] == 0 and window["checks"] >= exp * 0.9 else "Degraded")
                window = {"checks": 0, "ok": 0, "failed": 0, "started": time.time(), "last_outcome": window.get("last_outcome")}
                last_beat = time.monotonic()
            store.save()
            nxt += s.poll_seconds
            if nxt < time.monotonic():  # a long chart run: resume the schedule from now
                nxt = time.monotonic() + 1
            while not stop["flag"] and time.monotonic() < nxt:
                time.sleep(min(1.0, nxt - time.monotonic()))
        log("runner_stopped", reason="signal" if stop["flag"] else "GA6 closed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
