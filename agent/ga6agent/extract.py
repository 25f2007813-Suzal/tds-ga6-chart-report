"""ChartDataExtractor: five deterministic tiers that turn a ChartDump into candidate {code: dollars} maps.

Tier order (kit): 1 rendered JSON/script data in the page, 2 captured network payloads, 3 chart-library runtime
structures and page globals, 4 SVG/DOM/table inspection, 5 hover tooltips. Every tier only reads data; nothing
found in the page is ever executed or followed. Approximate values (12.3k, 1.2M) are rejected.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

CODE = r"(?:[A-Z]{1,3}-?\d{1,4}|\d{4}-\d{2}-\d{2})"
CODE_RE = re.compile(rf"^{CODE}$")
CODE_FIND = re.compile(rf"(?<![A-Za-z0-9-]){CODE}(?![A-Za-z0-9])")
NUM = r"-?\$?\s*\d[\d,]*(?:\.\d+)?\s*[kKmM]?(?![\w])"
PREFERRED = ("revenue", "rev", "value", "amount", "sales", "total", "y", "v", "val")
ASSIGN_RE = re.compile(r"(?i)assignment(?:\s*id)?\s*[:#=]?\s*([A-Za-z0-9][A-Za-z0-9_-]{2,})")


@dataclass
class Candidate:
    tier: str
    values: dict
    detail: str = ""
    assignment: str | None = None
    agree: list = field(default_factory=list)

    def key(self) -> str:
        return json.dumps(sorted(self.values.items()))


def is_code(x) -> bool:
    return isinstance(x, str) and bool(CODE_RE.match(x.strip()))


def money(x):
    """-> (int dollars, exact?) or None."""
    if isinstance(x, bool):
        return None
    if isinstance(x, (int, float)):
        return (int(round(x)), True)
    if isinstance(x, dict):
        for k in ("y", "value", "revenue", "v"):
            if k in x:
                return money(x[k])
        return None
    if not isinstance(x, str):
        return None
    t = x.strip().replace(" ", "")
    m = re.fullmatch(r"(-?)\$?(-?)(\d[\d,]*(?:\.\d+)?)([kKmM]?)", t)
    if not m:
        return None
    v = float(m.group(3).replace(",", ""))
    if m.group(1) or m.group(2):
        v = -v
    if m.group(4):
        return (int(round(v * (1000 if m.group(4) in "kK" else 1_000_000))), False)
    return (int(round(v)), True)


# ----------------------------------------------------------------------------------- generic JSON walking
def walk_json(obj, tier: str, path: str = "$", out: list | None = None, depth: int = 0) -> list[Candidate]:
    out = [] if out is None else out
    if depth > 12:
        return out
    if isinstance(obj, dict):
        # a) {"D01": 123, ...}
        codes = [k for k in obj if is_code(k)]
        if len(codes) >= 3 and len(codes) >= 0.8 * len(obj):
            vals = {k: money(obj[k]) for k in codes}
            if all(v and v[1] for v in vals.values()):
                out.append(Candidate(tier, {k: v[0] for k, v in vals.items()}, f"object map at {path}"))
        # c) parallel arrays: labels + numeric arrays (also Chart.js-like datasets)
        label_lists = {k: v for k, v in obj.items() if isinstance(v, list) and len(v) >= 3 and all(is_code(i) for i in v)}
        if label_lists:
            for lk, labels in label_lists.items():
                for nk, arr in _numeric_arrays(obj, len(labels)):
                    vals = [money(a) for a in arr]
                    if all(v and v[1] for v in vals):
                        out.append(Candidate(tier, dict(zip(labels, [v[0] for v in vals])), f"parallel arrays {path}.{lk} + {nk}"))
        for k, v in obj.items():
            walk_json(v, tier, f"{path}.{k}", out, depth + 1)
    elif isinstance(obj, list):
        # b) list of records with a code field + numeric field(s)
        if len(obj) >= 3 and all(isinstance(i, dict) for i in obj):
            code_fields = [f for f in obj[0] if all(is_code(r.get(f)) for r in obj)]
            for cf in code_fields:
                num_fields = [f for f in obj[0] if f != cf and all(money(r.get(f)) and money(r.get(f))[1] for r in obj)]
                num_fields.sort(key=lambda f: (0 if f.lower() in PREFERRED or "revenue" in f.lower() else 1, f))
                for nf in num_fields:
                    out.append(Candidate(tier, {r[cf].strip(): money(r[nf])[0] for r in obj}, f"records {path}[*].{cf} -> {nf}"))
        # d) [["D01", 123], ...]
        if len(obj) >= 3 and all(isinstance(i, list) and len(i) >= 2 and is_code(i[0]) for i in obj):
            for col in range(1, len(obj[0])):
                vals = [money(i[col]) if len(i) > col else None for i in obj]
                if all(v and v[1] for v in vals):
                    out.append(Candidate(tier, {i[0].strip(): v[0] for i, v in zip(obj, vals)}, f"pairs {path}[*][{col}]"))
        for n, v in enumerate(obj[:5000]):
            walk_json(v, tier, f"{path}[{n}]", out, depth + 1)
    return out


def _numeric_arrays(obj: dict, n: int):
    for k, v in obj.items():
        if isinstance(v, list) and len(v) == n and all(money(a) for a in v):
            yield k, v
        if isinstance(v, list) and all(isinstance(d, dict) for d in v):  # datasets: [{label, data:[...]}]
            for i, d in enumerate(v):
                for dk, dv in d.items():
                    if isinstance(dv, list) and len(dv) == n and all(money(a) for a in dv):
                        yield f"{k}[{i}]({d.get('label') or d.get('name') or ''}).{dk}", dv


def find_assignment_json(obj, depth: int = 0) -> str | None:
    if depth > 10:
        return None
    if isinstance(obj, dict):
        for k, v in obj.items():
            if re.search(r"(?i)assign", str(k)) and isinstance(v, (str, int)) and str(v).strip():
                return str(v).strip()
        for v in obj.values():
            r = find_assignment_json(v, depth + 1)
            if r:
                return r
    elif isinstance(obj, list):
        for v in obj[:200]:
            r = find_assignment_json(v, depth + 1)
            if r:
                return r
    return None


# ----------------------------------------------------------------------------------- JS / text parsing
def json_literals(src: str, limit: int = 400):
    """Yield parsed JSON-ish literals ({...} / [...]) found in script text."""
    found = 0
    i, n = 0, len(src)
    while i < n and found < limit:
        c = src[i]
        if c in "[{":
            end = _match(src, i)
            if end and end - i > 8:
                chunk = src[i:end + 1]
                if re.search(r"\d", chunk):
                    val = _loads(chunk)
                    if val is not None:
                        found += 1
                        yield val
                        i = end + 1
                        continue
        i += 1


def _match(s: str, start: int) -> int | None:
    stack, q, esc = [], None, False
    pairs = {"[": "]", "{": "}"}
    for j in range(start, min(len(s), start + 3_000_000)):
        ch = s[j]
        if q:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == q:
                q = None
            continue
        if ch in "\"'`":
            q = ch
        elif ch in pairs:
            stack.append(pairs[ch])
        elif ch in "]}":
            if not stack or stack.pop() != ch:
                return None
            if not stack:
                return j
    return None


def _loads(chunk: str):
    try:
        return json.loads(chunk)
    except Exception:
        pass
    t = re.sub(r"([{,]\s*)([A-Za-z_$][\w$]*)\s*:", r'\1"\2":', chunk)
    t = re.sub(r"'((?:[^'\\]|\\.)*)'", lambda m: json.dumps(m.group(1)), t)
    t = re.sub(r",\s*([\]}])", r"\1", t)
    try:
        return json.loads(t)
    except Exception:
        return None


def pairs_from_text(text: str) -> list[tuple[str, tuple[int, bool]]]:
    """'D03: $45,210' / 'D03\nRevenue $45,210' / 'Revenue on D03 is 45210' -> [('D03', (45210, True))]."""
    t = re.sub(r"\s+", " ", text)
    out = []
    for m in CODE_FIND.finditer(t):
        code = m.group(0)
        tail = t[m.end(): m.end() + 120]
        nxt = CODE_FIND.search(tail)
        if nxt:
            tail = tail[: nxt.start()]
        rv = re.search(rf"(?i)revenue[^0-9$-]{{0,12}}({NUM})", tail)
        num = rv.group(1) if rv else (re.search(NUM, tail).group(0) if re.search(NUM, tail) else None)
        if num:
            v = money(num.replace(" ", ""))
            if v:
                out.append((code, v))
    return out


def _from_pairs(pairs, tier, detail) -> Candidate | None:
    vals, bad = {}, False
    for code, (v, exact) in pairs:
        if not exact:
            bad = True
        if code in vals and vals[code] != v:
            bad = True
        vals[code] = v
    if len(vals) >= 3 and not bad:
        return Candidate(tier, vals, detail)
    return None


# ----------------------------------------------------------------------------------- the five tiers
def tier1_dom_data(d) -> list[Candidate]:
    out = []
    for b in d.json_blocks:
        v = _loads(b)
        if v is not None:
            out += walk_json(v, "1-dom-json", "script[json]")
    for n, src in enumerate(d.scripts):
        for lit in json_literals(src):
            out += walk_json(lit, "1-dom-script", f"script[{n}]")
    return out


def tier2_network(d) -> list[Candidate]:
    out = []
    for path, body in d.network:
        v = _loads(body.strip()) if body.strip()[:1] in "[{" else None
        if v is not None:
            out += walk_json(v, "2-network", path)
        else:
            c = _from_pairs(pairs_from_text(body), "2-network-text", path)
            if c:
                out.append(c)
    return out


def tier3_runtime(d) -> list[Candidate]:
    out = walk_json((d.runtime or {}).get("libs", {}), "3-chart-library", "libs")
    out += walk_json((d.runtime or {}).get("globals", {}), "3-page-globals", "window")
    return out


def tier4_svg_dom(d) -> list[Candidate]:
    out, pairs = [], []
    for it in d.dom_items:
        a = it.get("attrs", {})
        code = next((a[k] for k in ("data-date", "data-code", "data-label", "data-x", "data-key") if is_code(a.get(k))), None)
        val = next((money(a[k]) for k in ("data-value", "data-revenue", "data-y", "data-amount") if a.get(k) and money(a.get(k))), None)
        if code and val:
            pairs.append((code.strip(), val))
        for txt in (it.get("title"), a.get("aria-label"), a.get("title")):
            if txt:
                pairs += pairs_from_text(txt)
        if it.get("data") is not None:
            out += walk_json([it["data"]] if isinstance(it["data"], dict) else it["data"], "4-svg-bound-data", "svg.__data__")
    c = _from_pairs(pairs, "4-svg-dom", "data-*/title/aria-label on chart elements")
    if c:
        out.append(c)
    bound = [it["data"] for it in d.dom_items if isinstance(it.get("data"), dict)]
    if len(bound) >= 3:
        out += walk_json(bound, "4-svg-bound-data", "svg.__data__[]")
    for ti, rows in enumerate(d.tables):
        if len(rows) < 3:
            continue
        hdr = [h.lower() for h in rows[0]]
        body = rows[1:] if not any(is_code(c) for c in rows[0]) else rows
        ncol = max(len(r) for r in body)
        for cc in range(ncol):
            if all(len(r) > cc and is_code(r[cc]) for r in body):
                cols = sorted(range(ncol), key=lambda k: 0 if k < len(hdr) and "revenue" in hdr[k] else 1)
                for vc in cols:
                    if vc == cc:
                        continue
                    vals = [money(r[vc]) if len(r) > vc else None for r in body]
                    if all(v and v[1] for v in vals):
                        out.append(Candidate("4-table", {r[cc].strip(): v[0] for r, v in zip(body, vals)}, f"table[{ti}] col {cc}->{vc}"))
    return out


def tier5_tooltips(d) -> list[Candidate]:
    pairs = []
    for t in d.tooltips:
        pairs += pairs_from_text(t)
    c = _from_pairs(pairs, "5-tooltips", f"{len(d.tooltips)} distinct tooltips while sweeping the chart")
    return [c] if c else []


def tier6_ocr_images(d) -> list[Candidate]:
    """Value labels drawn as pictures (data-URI or <img>) next to a date code, read with local OCR."""
    by_code: dict[str, set] = {}
    for im in getattr(d, "images", []) or []:
        code, txt = im.get("near_code"), im.get("ocr_digits")
        if not code or not txt:
            continue
        v = money(txt)
        if v and v[1]:
            by_code.setdefault(code.strip(), set()).add(v[0])
    vals = {k: next(iter(v)) for k, v in by_code.items() if len(v) == 1}
    if len(vals) >= 3:
        return [Candidate("6-ocr-images", dict(sorted(vals.items())), f"OCR of {len(vals)} value images beside date codes")]
    return []


TIERS = (tier1_dom_data, tier2_network, tier3_runtime, tier4_svg_dom, tier5_tooltips, tier6_ocr_images)


def assignment_id(d) -> str | None:
    m = ASSIGN_RE.search(d.visible_text or "")
    if m:
        return m.group(1)
    for b in d.json_blocks:
        r = find_assignment_json(_loads(b))
        if r:
            return r
    for _, body in d.network:
        r = find_assignment_json(_loads(body)) if body.strip()[:1] in "[{" else None
        if r:
            return r
    r = find_assignment_json((d.runtime or {}).get("globals", {}))
    if r:
        return r
    m = ASSIGN_RE.search(re.sub(r"<[^>]+>", " ", d.html or ""))
    return m.group(1) if m else None


def expected_codes(d) -> set[str]:
    """Codes visible as text in the page (axis labels, legends, tables). Empty if the chart is canvas-only."""
    texts = [d.visible_text or ""] + [it.get("text") or "" for it in d.dom_items if it.get("tag") in ("text", "tspan", "span", "td", "th", "div", "li")]
    codes = set()
    for t in texts:
        codes.update(c for c in CODE_FIND.findall(t))
    return codes


def run_all(d) -> list[Candidate]:
    cands: list[Candidate] = []
    for fn in TIERS:
        try:
            cands += fn(d)
        except Exception as e:  # a broken tier must not stop the others
            cands.append(Candidate(fn.__name__ + "-error", {}, repr(e)[:200]))
    return cands
