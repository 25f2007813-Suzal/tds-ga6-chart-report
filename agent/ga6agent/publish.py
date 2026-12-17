"""GitHubPublisher: one commit with report.json + README.md + extract.txt, fail-closed secret scan, public check."""
from __future__ import annotations

import json
import os
import subprocess
import time
import urllib.request
from pathlib import Path

from .config import Settings
from .extract import Candidate
from .redaction import SecretRedactor

FILES = ("report.json", "README.md", "extract.txt")


class PublishError(Exception):
    pass


def artifacts(c: Candidate, run_at: str, notes: list[str]) -> dict[str, str]:
    report = json.dumps({"assignment": c.assignment, "values": dict(sorted(c.values.items()))}, indent=2) + "\n"
    readme = f"""# GA6 chart report

Automated report for TDS GA6 question 2, "The chart without a CSV".

- Assignment: `{c.assignment}`
- Values: {len(c.values)} date codes ({min(c.values)}–{max(c.values)}), whole US dollars
- Extracted: {run_at}
- Method: tier `{c.tier}` ({c.detail}); confirmed by: {', '.join(c.agree)}

`report.json` holds the values. `extract.txt` explains how they were extracted and how to reproduce it.
The agent that produced this report is in `agent/` in this same commit.
"""
    extract = f"""HOW THESE VALUES WERE EXTRACTED (reproducible)
================================================

Agent code: agent/ga6agent/ in this same commit (browser.py, extract.py, validate.py).
Run at: {run_at}

1. Open $CHART_URL (the student's private GA6 "Open your chart" link; it is never stored in this repo)
   in headless Chromium with a default-deny network policy (ga6agent/browser.py: collect()).
2. Collect the rendered page: inline scripts, JSON blocks, same-origin network responses, chart-library runtime
   objects (Chart.js / ECharts / Plotly / Highcharts / D3), SVG/DOM elements and tables, and the tooltip text
   seen while sweeping the mouse across the chart.
3. Run the five deterministic extraction tiers (ga6agent/extract.py: run_all()):
     1 inline JSON/script data   2 network payloads   3 chart-library objects / page globals
     4 SVG data-*/title/aria-label and tables   5 hover tooltips
   Approximate values (k/M units) are rejected; cents are rounded to whole dollars.
4. Validate and rank (ga6agent/validate.py: rank()): every candidate needs the assignment ID, integer values and
   every date code that is printed on the chart; candidates confirmed by more independent tiers rank first.

Chosen candidate: tier {c.tier} — {c.detail}
Independent tiers giving exactly the same values: {', '.join(c.agree)}

To reproduce with the agent:
    cd agent && GA6_DRY_RUN=1 uv run python -m ga6agent once     # needs GA6_CHART_LINK=$CHART_URL

Other notes:
""" + "\n".join("  - " + n for n in notes[:25]) + "\n"
    return {"report.json": report, "README.md": readme, "extract.txt": extract}


def _git(s: Settings, *args, check=True) -> str:
    env = dict(os.environ)
    r = subprocess.run(["git", "-C", str(s.repo_dir), *args], capture_output=True, text=True, env=env, timeout=120)
    if check and r.returncode != 0:
        raise PublishError(f"git {args[0]} failed: {r.stderr.strip()[:300]}")
    return r.stdout.strip()


def publish(s: Settings, files: dict[str, str], redactor: SecretRedactor, log) -> str:
    for name, text in files.items():
        redactor.assert_no_secrets(text, name)  # fail closed before anything touches git
    if not s.push:
        out = s.runtime_dir / "dry-run"
        out.mkdir(parents=True, exist_ok=True)
        for name, text in files.items():
            (out / name).write_text(text)
        log("dry_run_artifacts", dir=str(out))
        return f"https://github.com/{s.repo_owner}/{s.repo_name}/blob/{'0' * 40}/report.json"

    _git(s, "pull", "--rebase", "--autostash", "--quiet", check=False)
    for name, text in files.items():
        Path(s.repo_dir, name).write_text(text)
    _git(s, "add", *FILES)
    staged = subprocess.run(["git", "-C", str(s.repo_dir), "diff", "--cached", "--quiet"]).returncode != 0
    if staged:
        _git(s, "commit", "-m", f"Report for {json.loads(files['report.json'])['assignment']}")
    else:
        log("publish_unchanged", note="identical report already committed")
    for attempt in range(4):
        r = subprocess.run(["git", "-C", str(s.repo_dir), "push", "--quiet", "origin", "HEAD:main"], capture_output=True, text=True, timeout=120)
        if r.returncode == 0:
            break
        log("push_retry", attempt=attempt + 1, err=redactor.redact(r.stderr, 300))
        _git(s, "pull", "--rebase", "--autostash", "--quiet", check=False)
    else:
        raise PublishError("git push failed 4 times")
    sha = _git(s, "rev-parse", "HEAD")
    for name in FILES:  # the committed files must equal what we validated
        if _git(s, "show", f"{sha}:{name}") != files[name].strip():
            raise PublishError(f"committed {name} differs from validated content")
    permalink = f"https://github.com/{s.repo_owner}/{s.repo_name}/blob/{sha}/report.json"
    if s.verify_public:
        raw = f"https://raw.githubusercontent.com/{s.repo_owner}/{s.repo_name}/{sha}/report.json"
        for _ in range(30):
            try:
                with urllib.request.urlopen(urllib.request.Request(raw, headers={"Cache-Control": "no-cache"}), timeout=15) as resp:
                    if resp.status == 200 and json.loads(resp.read()) == json.loads(files["report.json"]):
                        break
            except Exception:
                pass
            time.sleep(3)
        else:
            raise PublishError("report.json is not publicly readable at the commit after 90 s")
    log("published", permalink=permalink, sha=sha[:12])
    return permalink
