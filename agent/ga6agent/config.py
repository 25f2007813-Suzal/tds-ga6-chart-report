"""Settings: where the private GA6 link comes from, which hosts are allowed, where things are written.

The private link (email + quizSign) is read from the GA6_CHART_LINK environment variable (GitHub Actions
secret) or from ~/.config/tds-ga6-chart/link (laptop). It is never written into this repository.
"""
from __future__ import annotations

import os
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path

GA6_ORIGIN = "https://exam.sanand.workers.dev"
QUESTION_ID = "q-night-chart-server"
LINK_FILE = Path(os.environ.get("GA6_LINK_FILE", "~/.config/tds-ga6-chart/link")).expanduser()

# Hosts the chart page may load scripts/styles/fonts from. Never navigated to; no wildcards.
RESOURCE_ONLY_HOSTS = (
    "cdn.jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com", "esm.sh", "cdn.plot.ly",
    "code.highcharts.com", "d3js.org", "cdn.skypack.dev", "fonts.googleapis.com", "fonts.gstatic.com",
)
# GA6 closes Sun 20 Dec 2026 23:59:59 IST.
GA6_END_EPOCH = 1797791399


class ConfigError(Exception):
    pass


@dataclass
class Settings:
    origin: str
    email: str
    quiz_sign: str
    question_id: str = QUESTION_ID
    repo_owner: str = "25f2007813-Suzal"
    repo_name: str = "tds-ga6-chart-report"
    repo_dir: Path = field(default_factory=lambda: Path(__file__).resolve().parents[2])
    runtime_dir: Path = field(default_factory=lambda: Path(os.environ.get("GA6_RUNTIME_DIR", "~/.local/state/ga6agent")).expanduser())
    dry_run: bool = False
    ai_enabled: bool = False
    push: bool = True
    verify_public: bool = True
    poll_seconds: int = 30
    end_epoch: int = GA6_END_EPOCH
    test_mode: bool = False

    # --- URLs (contain secrets: only ever pass them to ga6api / browser, never log them) ---
    def query(self) -> str:
        return urllib.parse.urlencode({"email": self.email, "quizSign": self.quiz_sign, "questionId": self.question_id})

    @property
    def chart_url(self) -> str:
        return f"{self.origin}/questionData?{self.query()}"

    @property
    def status_url(self) -> str:
        return f"{self.origin}/night-chart-status?{self.query()}"

    @property
    def submit_url(self) -> str:
        return f"{self.origin}/night-chart-submit"

    @property
    def origin_host(self) -> str:
        return urllib.parse.urlsplit(self.origin).hostname or ""

    def secrets(self) -> list[str]:
        return [self.email, self.quiz_sign, self.chart_url, self.status_url]

    def ensure_dirs(self) -> None:
        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.runtime_dir, 0o700)


def parse_link(link: str, *, test_mode: bool = False) -> tuple[str, str, str]:
    link = "".join(link.split())
    parts = urllib.parse.urlsplit(link)
    origin = f"{parts.scheme}://{parts.netloc}"
    if not test_mode and origin != GA6_ORIGIN:
        raise ConfigError("chart link must start with " + GA6_ORIGIN)
    if test_mode and parts.hostname not in ("127.0.0.1", "localhost"):
        raise ConfigError("test mode only allows a local fake GA6 server")
    if parts.path != "/questionData":
        raise ConfigError("chart link must be the question 2 'Open your chart' link")
    q = urllib.parse.parse_qs(parts.query)
    email, sign, qid = q.get("email", [""])[0], q.get("quizSign", [""])[0], q.get("questionId", [""])[0]
    if not email or not sign or qid != QUESTION_ID:
        raise ConfigError("chart link is missing email, quizSign or the question 2 id")
    return origin, email, sign


def load(**overrides) -> Settings:
    test_mode = bool(overrides.pop("test_mode", False) or os.environ.get("GA6_TEST_MODE") == "1")
    link = os.environ.get("GA6_CHART_LINK") or (LINK_FILE.read_text() if LINK_FILE.exists() else "")
    if not link.strip():
        raise ConfigError(f"no chart link: set GA6_CHART_LINK or save it to {LINK_FILE}")
    origin, email, sign = parse_link(link, test_mode=test_mode)
    s = Settings(origin=origin, email=email, quiz_sign=sign, test_mode=test_mode)
    env_bool = lambda k, d: os.environ.get(k, str(d)).lower() in ("1", "true", "yes")
    s.dry_run = env_bool("GA6_DRY_RUN", False)
    s.ai_enabled = env_bool("GA6_AI_ENABLED", False)
    s.push = env_bool("GA6_PUSH", not s.dry_run)
    s.verify_public = env_bool("GA6_VERIFY_PUBLIC", s.push)
    for k, v in overrides.items():
        setattr(s, k, v)
    return s
