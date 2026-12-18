import json
import subprocess

import pytest

from conftest import FAKE_EMAIL, FAKE_SIGN, FakeGA6, make_values
from ga6agent import ga6api
from ga6agent.browser import collect
from ga6agent.config import ConfigError, parse_link
from ga6agent.extract import Candidate, assignment_id, expected_codes, money, pairs_from_text, run_all
from ga6agent.orchestrator import handle_window
from ga6agent.publish import artifacts
from ga6agent.redaction import SecretLeak, SecretRedactor
from ga6agent.state import Log, StateStore
from ga6agent.validate import rank


# ------------------------------------------------------------------ config & security
def test_link_must_be_ga6_origin():
    with pytest.raises(ConfigError):
        parse_link("https://evil.example.com/questionData?email=a&quizSign=b&questionId=q-night-chart-server")
    with pytest.raises(ConfigError):
        parse_link("http://exam.sanand.workers.dev/questionData?email=a&quizSign=b&questionId=q-night-chart-server")
    with pytest.raises(ConfigError):
        parse_link("https://exam.sanand.workers.dev/questionData?email=a&quizSign=b&questionId=other")
    o, e, s = parse_link("https://exam.sanand.workers.dev/questionData?email=a%40b.c&quizSign=v2.1.x&questionId=q-night-chart-server")
    assert (o, e, s) == ("https://exam.sanand.workers.dev", "a@b.c", "v2.1.x")


def test_redactor_masks_all_forms_before_truncation():
    import base64, urllib.parse
    sign = "v2.1797000001.ABCDEFabcdef123456+/=="
    r = SecretRedactor([FAKE_EMAIL, sign])
    for text in (sign, urllib.parse.quote(sign, safe=""), base64.b64encode(sign.encode()).decode(), FAKE_EMAIL,
                 urllib.parse.quote(FAKE_EMAIL), "x?quizSign=whatever&y=1", "someone@else.org", "/home/someone/secret"):
        out = r.redact("prefix " + text + " suffix", limit=40)
        assert sign not in out and FAKE_EMAIL not in out and "whatever" not in out and "someone" not in out and "else.org" not in out


def test_assert_no_secrets_fails_closed():
    r = SecretRedactor([FAKE_EMAIL])
    for bad in (FAKE_EMAIL, "see /questionData?x", "quizSign", "mail me at a@b.co", "v2.1797000001.ABCDEFGHIJKLMNOPQRS"):
        with pytest.raises(SecretLeak):
            r.assert_no_secrets(bad)
    r.assert_no_secrets('{"assignment":"PRAC-1","values":{"D01":1}}')


def test_status_parsing_is_tolerant():
    assert ga6api.is_active({"active": True}) and ga6api.is_active({"active": 1}) and ga6api.is_active({"active": "open"})
    assert not ga6api.is_active({"active": False}) and not ga6api.is_active({})
    assert ga6api.deadline_epoch({"deadline": 1797454800000}) == 1797454800
    assert ga6api.deadline_epoch({"deadline": 1797454800}) == 1797454800
    assert ga6api.deadline_epoch({"deadline": "2026-12-17T00:30:00Z"}) == 1797467400
    assert ga6api.deadline_epoch({"deadline": "garbage"}) is None


# ------------------------------------------------------------------ parsing helpers & validation
def test_money_and_pairs():
    assert money("$45,210") == (45210, True) and money("45210.6") == (45211, True) and money("12.3k") == (12300, False)
    assert pairs_from_text("D03 — Revenue: $45,210 | Cost: $9,000") == [("D03", (45210, True))]
    assert pairs_from_text("D01: $1,000 D02: $2,000") == [("D01", (1000, True)), ("D02", (2000, True))]


def test_validator_rejects_missing_dupes_and_approximate():
    exp = {"D01", "D02", "D03", "D04"}
    good = Candidate("1-x", {"D01": 1, "D02": 2, "D03": 3, "D04": 4}, "revenue")
    missing = Candidate("2-x", {"D01": 1, "D02": 2, "D03": 3}, "x")
    floats = Candidate("3-x", {"D01": 1.5, "D02": 2, "D03": 3, "D04": 4}, "x")
    ranked, notes = rank([missing, floats, good, Candidate("5-y", dict(good.values), "tooltip")], "A-1", exp)
    assert len(ranked) == 1 and ranked[0].values == good.values and set(ranked[0].agree) == {"1-x", "5-y"}
    assert any("missing" in n for n in notes) and any("non-integer" in n for n in notes)
    fresh = Candidate("1-x", {"D01": 1, "D02": 2, "D03": 3, "D04": 4}, "revenue")
    assert rank([fresh], None, exp)[0] == []  # no assignment id -> rejected


def test_artifacts_contain_no_secrets():
    c = Candidate("1-dom-json", {"D01": 5, "D02": 6, "D03": 7}, "records", assignment="PRAC-1", agree=["1-dom-json"])
    files = artifacts(c, "now", ["a note"])
    r = SecretRedactor([FAKE_EMAIL, FAKE_SIGN])
    for name, text in files.items():
        r.assert_no_secrets(text, name)
    assert json.loads(files["report.json"]) == {"assignment": "PRAC-1", "values": {"D01": 5, "D02": 6, "D03": 7}}
    assert "$CHART_URL" in files["extract.txt"]


# ------------------------------------------------------------------ the five tiers on real headless Chromium
@pytest.mark.parametrize("fixture,tier", [("jsondom", "1"), ("network", "2"), ("chartlib", "3"), ("svg", "4"), ("canvas", "5")])
def test_each_tier_extracts_exact_values(fixture, tier, settings_for, git_repo):
    vals, aid = make_values(hash(fixture) % 1000), f"PRAC-{fixture.upper()}"
    fake = FakeGA6(fixture, vals, aid, git_repo)
    try:
        s = settings_for(fake, git_repo)
        d = collect(s)
        assert assignment_id(d) == aid
        ranked, notes = rank(run_all(d), assignment_id(d), expected_codes(d))
        assert ranked, notes
        assert ranked[0].values == vals, (ranked[0].tier, ranked[0].detail)
        assert any(t.startswith(tier) for t in ranked[0].agree)
        if fixture == "jsondom":
            assert "revenue" in ranked[0].detail.lower()  # the revenue field, never the decoy cost field
    finally:
        fake.close()


def test_browser_blocks_outside_hosts_and_redirects(settings_for, git_repo):
    vals = make_values(3)
    fake = FakeGA6("jsondom", vals, "PRAC-B", git_repo)
    try:
        s = settings_for(fake, git_repo)
        from ga6agent.browser import Policy
        p = Policy(s)
        assert p.decide("https://example.com/x.js", "script", False) == "block"
        assert p.decide("https://cdn.jsdelivr.net/npm/chart.js", "script", False) == "allow"
        assert p.decide("https://cdn.jsdelivr.net/", "document", True) == "block"  # CDNs are never navigated to
        assert p.decide(f"http://127.0.0.1:{fake.port}/x", "document", True) == "ga6"
        s.status_url  # noqa
        with pytest.raises(ga6api.GA6Error):
            ga6api._request(__import__("urllib.request").request.Request(f"http://127.0.0.1:{fake.port}/redirect"), 5)
    finally:
        fake.close()


# ------------------------------------------------------------------ end to end against the fake GA6
@pytest.mark.parametrize("fixture", ["chartlib", "canvas"])
def test_end_to_end_publish_submit_verify(fixture, settings_for, git_repo):
    vals, aid = make_values(42), "PRAC-E2E"
    fake = FakeGA6(fixture, vals, aid, git_repo)
    try:
        s = settings_for(fake, git_repo)
        r = SecretRedactor(s.secrets())
        store = StateStore(s.runtime_dir / "state.json")
        log = Log(s.runtime_dir / "agent.log", r, echo=False)
        st = ga6api.status(s)
        res = handle_window(s, st, store, r, log)
        assert res.get("score") == 1.0, res
        assert fake.best == 1.0 and len(fake.submits) == 1
        assert "/blob/" in fake.submits[0] and len(fake.submits[0].split("/blob/")[1].split("/")[0]) == 40
        sha = fake.submits[0].split("/blob/")[1].split("/")[0]
        for name in ("report.json", "README.md", "extract.txt"):
            text = subprocess.run(["git", "-C", str(git_repo), "show", f"{sha}:{name}"], capture_output=True, text=True).stdout
            assert text and FAKE_EMAIL not in text and "quizSign" not in text
        author = subprocess.run(["git", "-C", str(git_repo), "log", "-1", "--format=%ae", sha], capture_output=True, text=True).stdout
        assert author.strip().endswith("@users.noreply.github.com")
        logtext = (s.runtime_dir / "agent.log").read_text()
        assert FAKE_EMAIL not in logtext and "FAKEsignature" not in logtext
    finally:
        fake.close()


def test_wrong_first_answer_falls_back_to_next_candidate(settings_for, git_repo, monkeypatch):
    vals, aid = make_values(7), "PRAC-RETRY"
    fake = FakeGA6("svg", vals, aid, git_repo)
    try:
        s = settings_for(fake, git_repo)
        import ga6agent.orchestrator as orch
        real_rank = orch.rank

        def rank_with_decoy(cands, a, e):
            ranked, notes = real_rank(cands, a, e)
            decoy = Candidate("1-decoy", {k: v + 1 for k, v in vals.items()}, "decoy", assignment=a, agree=["1-decoy"])
            return [decoy] + ranked, notes

        monkeypatch.setattr(orch, "rank", rank_with_decoy)
        r = SecretRedactor(s.secrets())
        res = handle_window(s, ga6api.status(s), StateStore(s.runtime_dir / "st.json"), r, Log(None, r, echo=False))
        assert res.get("score") == 1.0 and len(fake.submits) == 2
    finally:
        fake.close()


def test_image_values_beat_bucket_decoy_and_email_crops_are_dropped(settings_for, git_repo):
    """Regression for 18 Dec: 'bucket' (bar height) must not be submitted before the OCR'd value images, and any
    crop that shows the student's email must be deleted before the AI could see it."""
    vals, aid = make_values(11, 12), "PRAC-IMG"
    fake = FakeGA6("imgbar", vals, aid, git_repo)
    try:
        s = settings_for(fake, git_repo)
        r = SecretRedactor(s.secrets())
        res = handle_window(s, ga6api.status(s), StateStore(s.runtime_dir / "st.json"), r, Log(s.runtime_dir / "a.log", r, echo=False))
        assert res.get("score") == 1.0, res
        assert len(fake.submits) == 1
        logtext = (s.runtime_dir / "a.log").read_text()
        assert '"6-ocr-images"' in logtext
        from ga6agent import ocr
        shots = list((s.runtime_dir / "windows").rglob("*.png"))
        assert any(p.name.startswith("chart_") for p in shots), "the chart crop should be kept, with the email masked"
        for p in shots:
            t = ocr.text(p)
            assert FAKE_EMAIL not in t and "@ds." not in t and "9999999" not in t, p.name
        dump = next((s.runtime_dir / "windows").rglob("dump.redacted.json")).read_text()
        assert FAKE_EMAIL not in dump and "FAKEsignature" not in dump
    finally:
        fake.close()
