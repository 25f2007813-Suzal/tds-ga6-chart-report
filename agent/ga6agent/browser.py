"""Hardened headless Chromium: opens the chart and collects a ChartDump for the extraction tiers.

Hardening (from the kit): default-deny request routing (GA6 origin for navigation and data; a fixed list of CDN
hosts for scripts/styles/fonts only), 3xx redirects blocked before they are followed, WebSockets closed before they
connect, service workers blocked, downloads off, popups closed. Page content is treated as untrusted data.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import urllib.parse
from pathlib import Path
from dataclasses import dataclass, field

from .config import RESOURCE_ONLY_HOSTS, Settings

CANDIDATE_BROWSERS = ("/usr/bin/chromium", "/usr/bin/google-chrome-stable", "/usr/bin/chromium-browser")


@dataclass
class ChartDump:
    html: str = ""
    visible_text: str = ""
    scripts: list[str] = field(default_factory=list)          # inline <script> bodies
    json_blocks: list[str] = field(default_factory=list)      # <script type=application/json> etc.
    network: list[tuple[str, str]] = field(default_factory=list)  # (path, body) of JSON/text responses
    runtime: dict = field(default_factory=dict)               # chart-library structures + page globals
    dom_items: list[dict] = field(default_factory=list)       # SVG/HTML elements with titles/aria/data-*
    tables: list[list[list[str]]] = field(default_factory=list)
    tooltips: list[str] = field(default_factory=list)
    blocked: list[str] = field(default_factory=list)          # requests the policy refused
    console: list[str] = field(default_factory=list)
    images: list[dict] = field(default_factory=list)          # saved PNGs: {file, source, near_code}

    def to_json(self) -> str:
        return json.dumps(self.__dict__, default=str)


RUNTIME_JS = r"""
() => {
  const safe = v => { try { return JSON.parse(JSON.stringify(v)); } catch(e) { return null; } };
  const out = {libs: {}, globals: {}};
  try { if (window.Chart) { const inst = Object.values(window.Chart.instances || {}); out.libs.chartjs = inst.map(c => ({type: c.config && c.config.type, labels: safe(c.data && c.data.labels), datasets: ((c.data && c.data.datasets) || []).map(d => ({label: d.label, data: safe(d.data)}))})); } } catch(e) {}
  try { if (window.echarts) out.libs.echarts = [...document.querySelectorAll('[_echarts_instance_]')].map(el => safe(window.echarts.getInstanceByDom(el).getOption())); } catch(e) {}
  try { const p = [...document.querySelectorAll('.js-plotly-plot')].map(el => safe(el.data)); if (p.length) out.libs.plotly = p; } catch(e) {}
  try { if (window.Highcharts) out.libs.highcharts = (window.Highcharts.charts || []).filter(Boolean).map(c => c.series.map(s => ({name: s.name, data: s.data.map(p => ({x: p.x, y: p.y, name: p.name, category: p.category}))}))); } catch(e) {}
  try { if (window.d3) { const d = [...document.querySelectorAll('svg *')].map(e => e.__data__).filter(v => v !== undefined).slice(0, 5000); if (d.length) out.libs.d3 = safe(d); } } catch(e) {}
  try {
    const f = document.createElement('iframe'); f.style.display = 'none'; document.body.appendChild(f);
    const std = new Set(Object.getOwnPropertyNames(f.contentWindow)); f.remove();
    for (const k of Object.getOwnPropertyNames(window)) {
      if (std.has(k) || k.startsWith('__pw') || k.startsWith('webkit')) continue;
      let v; try { v = window[k]; } catch(e) { continue; }
      if (typeof v === 'function' || v === null || typeof v !== 'object') { if (typeof v === 'string' || typeof v === 'number') out.globals[k] = v; continue; }
      const s = safe(v); if (s !== null) { const t = JSON.stringify(s); if (t.length < 400000) out.globals[k] = s; }
    }
  } catch(e) {}
  return out;
}
"""

DOM_JS = r"""
() => {
  const items = [];
  const pick = e => {
    const a = {}; for (const at of e.attributes) if (at.name.startsWith('data-') || ['aria-label','title','id','class','x','y','cx','cy','width','height','d','transform'].includes(at.name)) a[at.name] = at.value;
    const t = e.querySelector(':scope > title');
    return {tag: e.tagName.toLowerCase(), attrs: a, title: t ? t.textContent.trim() : null,
            text: e.children.length ? null : (e.textContent || '').trim().slice(0, 200), data: (() => { try { return e.__data__ === undefined ? null : JSON.parse(JSON.stringify(e.__data__)); } catch(_) { return null; } })()};
  };
  for (const e of document.querySelectorAll('svg *, [data-value], [data-date], [data-code], [aria-label]')) {
    if (['defs','style','clipPath','linearGradient','stop','title'].includes(e.tagName)) continue;
    items.push(pick(e)); if (items.length > 20000) break;
  }
  const tables = [...document.querySelectorAll('table')].map(t => [...t.rows].map(r => [...r.cells].map(c => c.innerText.trim())));
  const scripts = [...document.querySelectorAll('script:not([src])')].map(s => ({type: s.type || '', text: s.textContent}));
  return {items, tables, scripts};
}
"""

TOOLTIP_JS = r"""
() => {
  const bits = [];
  for (const e of document.querySelectorAll('[role=tooltip],[class*=tooltip i],[id*=tooltip i],[class*=tip i],[id*=tip i],[aria-live],[role=status],[class*=hover i],[class*=info i]')) {
    const s = getComputedStyle(e);
    if (s.display !== 'none' && s.visibility !== 'hidden' && parseFloat(s.opacity || '1') > 0.05) {
      const t = (e.innerText || e.textContent || '').trim(); if (t && t.length < 400) bits.push(t);
    }
  }
  return [...new Set(bits)].join(' | ');
}
"""


def chromium_path() -> str | None:
    if os.environ.get("GA6_USE_BUNDLED_CHROMIUM") == "1":
        return None
    for p in CANDIDATE_BROWSERS:
        if os.path.exists(p):
            return p
    return shutil.which("chromium")


class Policy:
    def __init__(self, s: Settings):
        self.origin_host = s.origin_host
        self.test_mode = s.test_mode
        self.chart_open = True  # /questionData is only fetched while a window is open

    def decide(self, url: str, resource_type: str, is_nav: bool) -> str:
        p = urllib.parse.urlsplit(url)
        if p.scheme in ("data", "blob", "about"):
            return "allow"
        if p.scheme not in ("https", "http") or (p.scheme == "http" and not self.test_mode):
            return "block"
        if p.hostname == self.origin_host:
            return "ga6"
        if p.hostname in RESOURCE_ONLY_HOSTS and not is_nav and resource_type in ("script", "stylesheet", "font", "image", "fetch", "xhr"):
            return "allow"
        return "block"


DATA_URI = re.compile(r"data:image/(?:png|jpe?g|gif|webp|svg\+xml)(?:;charset=[\w-]+)?;base64,[A-Za-z0-9+/=\\]{40,}")
CODE_NEAR = re.compile(r"(?<![A-Za-z0-9-])([A-Z]{1,3}-?\d{1,4}|\d{4}-\d{2}-\d{2})(?![A-Za-z0-9])")

# Draws any image URI (svg/webp/gif/...) onto a white canvas at 3x and returns PNG base64, for OCR and vision.
RASTER_JS = r"""
async (uris) => {
  const out = [];
  for (const u of uris) {
    try {
      const img = new Image(); img.src = u; await img.decode();
      const w = Math.max(1, img.naturalWidth || 60), h = Math.max(1, img.naturalHeight || 20), k = Math.min(3, 2400 / w);
      const c = document.createElement('canvas'); c.width = Math.round(w * k); c.height = Math.round(h * k);
      const g = c.getContext('2d'); g.fillStyle = '#fff'; g.fillRect(0, 0, c.width, c.height); g.drawImage(img, 0, 0, c.width, c.height);
      out.push(c.toDataURL('image/png').split(',')[1]);
    } catch (e) { out.push(null); }
  }
  return out;
}
"""

IMG_INFO_JS = r"""
() => [...document.querySelectorAll('img')].map((e, i) => {
  const r = e.getBoundingClientRect();
  let ctx = [e.alt, e.title, e.getAttribute('aria-label'), ...Object.values(e.dataset || {})].filter(Boolean).join(' ');
  let p = e.parentElement, hops = 0;
  while (p && hops < 3 && ctx.length < 300) { ctx += ' ' + (p.innerText || '').slice(0, 200); p = p.parentElement; hops++; }
  return {i, w: r.width, h: r.height, x: r.x, y: r.y, ctx: ctx.slice(0, 400)};
})
"""


def _near_code(text: str, start: int, end: int) -> str | None:
    before = CODE_NEAR.findall(text[max(0, start - 300):start])
    if before:
        return before[-1]
    after = CODE_NEAR.findall(text[end:end + 160])
    return after[0] if after else None


def _save_png(shots: Path, name: str, data: bytes, seen: set) -> str | None:
    h = hashlib.sha1(data).hexdigest()
    if h in seen:
        return None
    seen.add(h)
    f = shots / name
    f.write_bytes(data)
    os.chmod(f, 0o600)
    return f.name


def _mark(path: Path, png: bytes, x: float, y: float) -> None:
    """Saves a hover crop with a red cross at the mouse position (the cursor itself is not in screenshots)."""
    import io
    try:
        from PIL import Image, ImageDraw
        im = Image.open(io.BytesIO(png)).convert("RGB")
        d = ImageDraw.Draw(im)
        d.line((x - 9, y, x + 9, y), fill=(230, 0, 0), width=3)
        d.line((x, y - 9, x, y + 9), fill=(230, 0, 0), width=3)
        im.save(path)
    except Exception:
        path.write_bytes(png)
    os.chmod(path, 0o600)


def _capture_images(page, dump: ChartDump, shots: Path) -> None:
    """Saves (1) images embedded as data URIs in the page/scripts, rasterised to PNG, with the nearest date code,
    (2) <img> elements, (3) crops of each chart canvas/svg, and (4) crops taken while hovering across the chart, so
    canvas-drawn tooltips can be read. Never a full-page screenshot."""
    seen: set = set()
    texts = [dump.html] + dump.scripts + dump.json_blocks + [b for _, b in dump.network]
    found: list[tuple[str, str | None]] = []
    have = set()
    for t in texts:
        for m in DATA_URI.finditer(t or ""):
            u = m.group(0).replace("\\/", "/").replace("\\", "")
            if u in have:
                continue
            have.add(u)
            found.append((u, _near_code(t, m.start(), m.end())))
            if len(found) >= 300:
                break
    if found:
        try:
            pngs = page.evaluate(RASTER_JS, [u for u, _ in found])
        except Exception:
            pngs = [None] * len(found)
        for n, ((u, code), b64) in enumerate(zip(found, pngs)):
            if not b64:
                continue
            name = _save_png(shots, f"embedded_{n:03d}.png", base64.b64decode(b64), seen)
            if name:
                dump.images.append({"file": name, "source": "image embedded in the page data", "near_code": code})
    try:
        infos = page.evaluate(IMG_INFO_JS)
        els = page.query_selector_all("img")
        for info, el in list(zip(infos, els))[:120]:
            if info["w"] < 8 or info["h"] < 6:
                continue
            codes = CODE_NEAR.findall(info["ctx"] or "")
            name = _save_png(shots, f"img_{info['i']:03d}.png", el.screenshot(timeout=5000), seen)
            if name:
                dump.images.append({"file": name, "source": "<img> element on the page",
                                    "near_code": codes[0] if len(set(codes)) == 1 else None})
    except Exception as e:
        dump.console.append(f"[img-capture] {e}"[:200])
    vw = page.viewport_size or {"width": 1400, "height": 1000}
    charts = []
    for el in page.query_selector_all("canvas, svg"):
        b = el.bounding_box()
        if b and b["width"] >= 100 and b["height"] >= 60:
            charts.append(b)
    charts.sort(key=lambda b: -b["width"] * b["height"])
    for ci, b in enumerate(charts[:3]):
        clip = {"x": max(0, b["x"] - 20), "y": max(0, b["y"] - 20)}
        clip["width"] = min(vw["width"], b["x"] + b["width"] + 20) - clip["x"]
        clip["height"] = min(vw["height"], b["y"] + b["height"] + 20) - clip["y"]
        try:
            page.mouse.move(0, 0)
            name = _save_png(shots, f"chart_{ci}.png", page.screenshot(clip=clip, timeout=10000), seen)
            if name:
                dump.images.append({"file": name, "source": f"crop of chart element {ci} (no hover)", "near_code": None})
        except Exception:
            continue
        if ci > 1:
            continue
        hclip = {"x": max(0, b["x"] - 160), "y": max(0, b["y"] - 160)}
        hclip["width"] = min(vw["width"], b["x"] + b["width"] + 160) - hclip["x"]
        hclip["height"] = min(vw["height"], b["y"] + b["height"] + 160) - hclip["y"]
        hn = 0
        for frac_y in (0.85, 0.55, 0.3):
            for k in range(1, 80):
                x = b["x"] + b["width"] * k / 80
                try:
                    page.mouse.move(x, b["y"] + b["height"] * frac_y)
                    page.wait_for_timeout(50)
                    shot = page.screenshot(clip=hclip, timeout=5000)
                    h = hashlib.sha1(shot).hexdigest()
                    if h in seen:
                        continue
                    seen.add(h)
                    mx, my = x - hclip["x"], b["y"] + b["height"] * frac_y - hclip["y"]
                    name = f"hover_{ci}_{hn:03d}.png"
                    _mark(shots / name, shot, mx, my)
                except Exception:
                    continue
                hn += 1
                dump.images.append({"file": name, "near_code": None,
                                    "source": f"crop of chart {ci} while the mouse hovers at the red cross (x={mx:.0f}, y={my:.0f} px in this image)"})
                if hn >= 45:
                    break
            if hn >= 45:
                break
        page.mouse.move(0, 0)


def collect(s: Settings, *, hover: bool = True, log=None, shots_dir: Path | None = None) -> ChartDump:
    from playwright.sync_api import sync_playwright

    dump = ChartDump()
    policy = Policy(s)
    with sync_playwright() as p:
        kw = {"headless": True}
        if chromium_path():
            kw["executable_path"] = chromium_path()
        browser = p.chromium.launch(**kw)
        ctx = browser.new_context(viewport={"width": 1400, "height": 1000}, service_workers="block", accept_downloads=False)

        def route(route):
            req = route.request
            verdict = policy.decide(req.url, req.resource_type, req.is_navigation_request())
            if verdict == "block":
                dump.blocked.append(urllib.parse.urlsplit(req.url).hostname or req.url[:40])
                return route.abort()
            if verdict == "ga6":
                try:
                    resp = route.fetch(max_redirects=0)
                except Exception:
                    return route.abort()
                if 300 <= resp.status < 400:
                    dump.blocked.append("redirect")
                    return route.abort()
                return route.fulfill(response=resp)
            return route.continue_()

        ctx.route("**/*", route)
        try:
            ctx.route_web_socket("**/*", lambda ws: ws.close())
        except Exception:
            pass
        page = ctx.new_page()
        ctx.on("page", lambda pg: pg.close() if pg != page else None)  # close popups
        page.on("console", lambda m: dump.console.append(f"[{m.type}] {m.text}"[:300]))
        page.on("pageerror", lambda e: dump.console.append(f"[pageerror] {e}"[:300]))

        def on_response(r):
            try:
                ct = r.headers.get("content-type", "")
                if any(k in ct for k in ("json", "text/plain", "csv", "javascript")) and urllib.parse.urlsplit(r.url).hostname == policy.origin_host:
                    dump.network.append((urllib.parse.urlsplit(r.url).path, r.text()[:2_000_000]))
            except Exception:
                pass

        page.on("response", on_response)
        page.goto(s.chart_url, wait_until="networkidle", timeout=60000)
        page.wait_for_timeout(1500)
        dump.html = page.content()
        dump.visible_text = page.inner_text("body")[:200000]
        try:
            dump.runtime = page.evaluate(RUNTIME_JS)
        except Exception as e:
            dump.runtime = {"error": str(e)}
        try:
            dom = page.evaluate(DOM_JS)
            dump.dom_items, dump.tables = dom["items"], dom["tables"]
            for sc in dom["scripts"]:
                (dump.json_blocks if "json" in sc["type"] else dump.scripts).append(sc["text"][:2_000_000])
        except Exception as e:
            dump.console.append(f"[dom-error] {e}")
        if shots_dir is not None:
            try:
                _capture_images(page, dump, shots_dir)
            except Exception as e:
                dump.console.append(f"[capture-error] {e}"[:300])
        if hover:
            dump.tooltips = _hover(page)
        browser.close()
    if log:
        log("chart_collected", scripts=len(dump.scripts), json_blocks=len(dump.json_blocks), network=len(dump.network),
            dom_items=len(dump.dom_items), tables=len(dump.tables), tooltips=len(dump.tooltips), images=len(dump.images), blocked=sorted(set(dump.blocked))[:20])
    return dump


def _hover(page) -> list[str]:
    seen: list[str] = []

    def grab():
        try:
            t = page.evaluate(TOOLTIP_JS)
        except Exception:
            return
        if t and t not in seen:
            seen.append(t)

    for m in page.query_selector_all("svg circle, svg rect, svg path, svg [data-value], svg g[class*=point i], svg g[class*=bar i]")[:3000]:
        try:
            b = m.bounding_box()
            if not b or b["width"] * b["height"] > 200000:
                continue
            page.mouse.move(b["x"] + b["width"] / 2, b["y"] + b["height"] / 2)
            page.wait_for_timeout(30)
            grab()
        except Exception:
            pass
    for a in page.query_selector_all("canvas, svg"):
        b = a.bounding_box()
        if not b or b["width"] < 100 or b["height"] < 60:
            continue
        for frac in (0.1, 0.25, 0.4, 0.55, 0.7, 0.85, 0.95):
            y = b["y"] + b["height"] * frac
            x = b["x"]
            while x < b["x"] + b["width"]:
                page.mouse.move(x, y)
                page.wait_for_timeout(12)
                grab()
                x += 2
    return seen


def eval_in_page(s: Settings, js_body: str, timeout_ms: int = 60000):
    """Evaluate (AI-suggested) JavaScript inside the same hardened, network-restricted page."""
    from playwright.sync_api import sync_playwright

    policy = Policy(s)
    with sync_playwright() as p:
        kw = {"headless": True}
        if chromium_path():
            kw["executable_path"] = chromium_path()
        browser = p.chromium.launch(**kw)
        ctx = browser.new_context(service_workers="block", accept_downloads=False)

        def route(route):
            req = route.request
            v = policy.decide(req.url, req.resource_type, req.is_navigation_request())
            if v == "block":
                return route.abort()
            if v == "ga6":
                resp = route.fetch(max_redirects=0)
                return route.abort() if 300 <= resp.status < 400 else route.fulfill(response=resp)
            return route.continue_()

        ctx.route("**/*", route)
        page = ctx.new_page()
        page.goto(s.chart_url, wait_until="networkidle", timeout=timeout_ms)
        page.wait_for_timeout(1000)
        out = page.evaluate("async () => {" + js_body + "}")
        browser.close()
        return out
