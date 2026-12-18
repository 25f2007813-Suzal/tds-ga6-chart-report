"""One chart window: collect -> extract -> validate -> publish -> submit -> verify, retrying alternatives."""
from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path

from . import ga6api, ocr
from .browser import collect, eval_in_page
from .config import Settings
from .extract import Candidate, assignment_id, expected_codes, run_all, walk_json
from .publish import artifacts, publish
from .redaction import SecretRedactor
from .state import StateStore
from .validate import check, rank, ValidationError

MAX_SUBMITS_PER_WINDOW = 8


def _submit(s: Settings, c: Candidate, notes, redactor, store, win, log, deadline):
    if deadline and time.time() > deadline - 45:
        log("skip_submit", reason="too close to the deadline")
        return None
    files = artifacts(c, time.strftime("%Y-%m-%d %H:%M:%S %Z"), notes)
    permalink = publish(s, files, redactor, log)
    win["tried"].append(c.key())
    if s.dry_run:
        log("dry_run_submit_skipped", permalink=permalink, tier=c.tier, values=len(c.values))
        return {"dry_run": True, "correct": None, "total": len(c.values)}
    res = ga6api.submit(s, permalink)
    win["submits"].append({"permalink": permalink, "tier": c.tier, "result": res, "at": time.time(), "values": c.values})
    store.data["lifetime"]["submissions"] += 1
    store.save()
    log("submitted", tier=c.tier, agree=c.agree, result=res)
    return res


def _seed_tried_from_git(s: Settings, assignment: str, win: dict, log) -> None:
    """GitHub Actions has no laptop state: treat answers already committed for this assignment as tried, so the
    backup never resubmits an answer the laptop agent (or an earlier run) already had graded."""
    try:
        shas = subprocess.run(["git", "log", "--format=%H", "-n", "40", "--", "report.json"], cwd=s.repo_dir,
                              capture_output=True, text=True, timeout=30).stdout.split()
        n = 0
        for h in shas:
            body = subprocess.run(["git", "show", f"{h}:report.json"], cwd=s.repo_dir, capture_output=True, text=True, timeout=30).stdout
            try:
                rep = json.loads(body)
            except json.JSONDecodeError:
                continue
            if rep.get("assignment") == assignment and isinstance(rep.get("values"), dict):
                k = json.dumps(sorted(rep["values"].items()))
                if k not in win["tried"]:
                    win["tried"].append(k)
                    n += 1
        log("seeded_tried_from_git", answers=n)
    except Exception as e:
        log("seed_failed", error=repr(e)[:200])


def handle_window(s: Settings, st: dict, store: StateStore, redactor: SecretRedactor, log, notify=lambda m: None) -> dict:
    deadline = ga6api.deadline_epoch(st)
    key = str(st.get("deadline") or time.strftime("unknown-%Y%m%d%H"))
    win = store.window(key)
    win["attempts"] += 1
    store.save()

    shots = Path(s.runtime_dir) / "windows" / key / f"attempt-{win['attempts']}"
    shots.mkdir(parents=True, exist_ok=True, mode=0o700)
    dump = collect(s, log=log, shots_dir=shots)
    ocr.screen(dump, shots, redactor, log)
    try:  # private post-mortem copy (0600, redacted, never committed)
        f = shots / "dump.redacted.json"
        f.write_text(redactor.redact(dump.to_json()))
        os.chmod(f, 0o600)
    except Exception as e:
        log("dump_save_failed", error=redactor.redact(repr(e), 200))
    assignment = assignment_id(dump)
    expected = expected_codes(dump)
    if assignment:
        redactor.assert_no_secrets(assignment, "assignment id")
        if os.environ.get("GITHUB_ACTIONS") == "true":
            _seed_tried_from_git(s, assignment, win, log)
    cands, notes = rank(run_all(dump), assignment, expected)
    log("candidates", assignment=assignment, expected_codes=len(expected), valid=len(cands),
        ranking=[{"tier": c.tier, "agree": c.agree, "n": len(c.values), "detail": c.detail[:80]} for c in cands[:6]], rejected=notes[:10])

    best = None
    queue = [c for c in cands if c.key() not in win["tried"]]

    def try_ai(mode: str = "text"):
        if not s.ai_enabled:
            return []
        from .ai_fallback import ask_claude, feedback_text
        if mode == "vision" and not dump.images:
            return []
        ans = ask_claude(dump, redactor, log=log, feedback=feedback_text(win["submits"]),
                         shots=shots if mode == "vision" else None)
        if not ans:
            return []
        if "js" in ans and isinstance(ans["js"], str):
            try:
                ans = eval_in_page(s, ans["js"])  # runs only inside the hardened, network-restricted page
            except Exception as e:
                log("ai_js_failed", error=redactor.redact(repr(e), 300))
                return []
        if not isinstance(ans, dict) or not isinstance(ans.get("values"), dict):
            return []
        found = walk_json({"values": ans["values"]}, "A-claude", "ai")
        out = []
        for c in found:
            c.assignment = assignment or (str(ans.get("assignment")) if ans.get("assignment") else None)
            try:
                check(c, expected)
                c.agree = ["A-claude"]
                c.tier = "A-claude-" + mode
                out.append(c)
            except ValidationError as e:
                log("ai_candidate_rejected", reason=str(e))
        return out

    ai_modes = ["text", "vision"]

    def next_ai():
        while ai_modes:
            got = [c for c in try_ai(ai_modes.pop(0)) if c.key() not in win["tried"]]
            if got:
                return got
        return []

    if not queue:
        queue = next_ai()
    submits = 0
    while queue and submits < MAX_SUBMITS_PER_WINDOW:
        c = queue.pop(0)
        if c.key() in win["tried"]:
            continue
        res = _submit(s, c, notes, redactor, store, win, log, deadline)
        submits += 1
        if res is None:
            break
        if res.get("dry_run"):
            best = {"dry_run": True, "tier": c.tier, "values": len(c.values), "assignment": c.assignment}
            break
        if res.get("total") and res.get("correct") == res.get("total"):
            st2 = ga6api.status(s)  # persistence check: re-read the saved best score
            win["completed"] = ga6api.score(st2) >= 1
            store.save()
            best = {"score": ga6api.score(st2), "tier": c.tier, "result": res}
            log("window_done" if win["completed"] else "score_not_persisted", status_score=ga6api.score(st2))
            notify(f"Chart solved: {res.get('correct')}/{res.get('total')} exact. Best score {ga6api.score(st2)}.")
            if win["completed"]:
                break
        else:
            best = {"tier": c.tier, "result": res}
        if not queue:
            queue = next_ai()
    if best is None:
        log("no_valid_candidate", notes=notes[:15])
        notify("Chart open but no valid answer found yet - see the agent log.")
    return best or {"error": "no valid candidate"}
