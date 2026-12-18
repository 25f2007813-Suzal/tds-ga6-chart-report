"""ExtractionValidator: rejects bad candidates and ranks the rest (agreement across tiers first)."""
from __future__ import annotations

from .extract import Candidate, is_code

TIER_RANK = {"1": 0, "2": 1, "3": 2, "4": 3, "5": 4, "6": 5, "A": 6}
# Field names that hold a bar height, bin or position rather than the revenue itself (seen on 18 Dec: "bucket").
NOT_REVENUE = ("bucket", "bin", "rank", "index", "idx", "order", "height", "px", "pos", "band", "level", "step")


def suspicious(c: Candidate) -> bool:
    """True for maps that look like scale positions, not dollars: tiny values or a non-revenue field name."""
    vals = sorted(c.values.values())
    if vals and vals[len(vals) // 2] < 100:
        return True
    field = c.detail.lower().rsplit("->", 1)[-1] if "->" in c.detail else ""
    return any(w in field for w in NOT_REVENUE)


class ValidationError(Exception):
    pass


def check(c: Candidate, expected: set[str]) -> None:
    v = c.values
    if not c.assignment:
        raise ValidationError("no assignment ID found")
    if len(v) < 3:
        raise ValidationError("fewer than 3 values")
    if not all(is_code(k) for k in v):
        raise ValidationError("non-code keys")
    if not all(isinstance(x, int) and not isinstance(x, bool) for x in v.values()):
        raise ValidationError("non-integer values")
    if any(x < 0 for x in v.values()):
        raise ValidationError("negative revenue")
    if expected and len(expected) >= 3:
        missing = expected - set(v)
        if missing:
            raise ValidationError(f"missing codes shown on the chart: {sorted(missing)[:8]}")


def rank(cands: list[Candidate], assignment: str | None, expected: set[str]) -> tuple[list[Candidate], list[str]]:
    """Returns (valid candidates best-first, rejection notes). Identical value maps are merged."""
    merged: dict[str, Candidate] = {}
    notes = []
    for c in cands:
        if not c.values:
            if c.detail:
                notes.append(f"{c.tier}: {c.detail}")
            continue
        c.assignment = c.assignment or assignment
        if expected and len(expected) >= 3 and set(c.values) > expected:
            c.values = {k: x for k, x in c.values.items() if k in expected}  # drop decoy codes not on the chart
        try:
            check(c, expected)
        except ValidationError as e:
            notes.append(f"{c.tier} ({c.detail}): rejected - {e}")
            continue
        k = c.key()
        if k in merged:
            merged[k].agree.append(c.tier)
        else:
            c.agree = [c.tier]
            merged[k] = c

    def score(c: Candidate):
        revenue_named = 0 if "revenue" in c.detail.lower() else 1
        exact_match = 0 if expected and set(c.values) == expected else 1
        return (suspicious(c), -len(set(t.split("-")[0] for t in c.agree)), exact_match, TIER_RANK.get(c.tier[:1], 9), revenue_named, -len(c.values))

    return sorted(merged.values(), key=score), notes
