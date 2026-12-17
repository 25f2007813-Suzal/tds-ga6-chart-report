"""Hardened headless Chromium: opens the chart and collects a ChartDump for the extraction tiers.

Hardening (from the kit): default-deny request routing (GA6 origin for navigation and data; a fixed list of CDN
hosts for scripts/styles/fonts only), 3xx redirects blocked before they are followed, WebSockets closed before they
connect, service workers blocked, downloads off, popups closed. Page content is treated as untrusted data.
"""
from __future__ import annotations

import json
import os
import shutil
import urllib.parse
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


def collect(s: Settings, *, hover: bool = True, log=None) -> ChartDump:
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
        if hover:
            dump.tooltips = _hover(page)
        browser.close()
    if log:
        log("chart_collected", scripts=len(dump.scripts), json_blocks=len(dump.json_blocks), network=len(dump.network),
            dom_items=len(dump.dom_items), tables=len(dump.tables), tooltips=len(dump.tooltips), blocked=sorted(set(dump.blocked))[:20])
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
