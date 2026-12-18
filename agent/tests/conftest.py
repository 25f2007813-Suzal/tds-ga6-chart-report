"""Synthetic charts + a fake GA6 server (status / questionData / submit) on 127.0.0.1 for end-to-end tests."""
from __future__ import annotations

import base64
import json
import random
import subprocess
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

FAKE_EMAIL = "99x9999999@ds.study.iitm.ac.in"
FAKE_SIGN = "v2.1797000000.FAKEsignatureFAKEsignature%2BFAKE%3D%3D"


def make_values(seed: int, n: int = 14) -> dict:
    rnd = random.Random(seed)
    return {f"D{i:02d}": rnd.randint(10000, 99000) for i in range(1, n + 1)}


def page(body: str, aid: str) -> str:
    return f"<!DOCTYPE html><html><head><meta charset=utf-8><title>Revenue</title></head><body><h2>Daily revenue</h2><p>Assignment: <b>{aid}</b></p>{body}</body></html>"


def fx_jsondom(v, aid):
    data = {"series": [{"date": k, "revenue": x, "cost": x // 3} for k, x in v.items()]}
    return page(f'<script type="application/json" id="d">{json.dumps(data)}</script><div id="c"></div>', aid)


def fx_network(v, aid):
    js = "fetch('/chart-data.json').then(r=>r.json()).then(d=>{document.getElementById('c').textContent='loaded '+d.points.length})"
    return page(f'<div id="c">loading</div><script>{js}</script>', aid)


def fx_chartlib(v, aid):
    labels, data = json.dumps(list(v)), json.dumps(list(v.values()))
    js = f"window.Chart={{instances:{{0:{{config:{{type:'bar'}},data:{{labels:{labels},datasets:[{{label:'Revenue',data:{data}}}]}}}}}}}};"
    return page(f"<canvas width=600 height=300></canvas><script>{js}</script>", aid)


def fx_svg(v, aid):
    pts = "".join(f'<circle cx="{40 + i * 30}" cy="{250 - x / 500:.1f}" r="5" data-cost="{x // 2}"><title>{k}: ${x:,}</title></circle>'
                  f'<text x="{40 + i * 30}" y="290">{k}</text>' for i, (k, x) in enumerate(v.items()))
    return page(f'<svg width="600" height="300">{pts}</svg>', aid)


def fx_canvas(v, aid):
    items = list(v.items())
    random.Random(1).shuffle(items)
    raw = json.dumps(items).encode()
    key = b"ga6"
    enc = base64.b64encode(bytes(b ^ key[i % 3] for i, b in enumerate(raw))).decode()
    js = f"""(function(){{const k=[103,97,54];const b=atob("{enc}");let s="";for(let i=0;i<b.length;i++)s+=String.fromCharCode(b.charCodeAt(i)^k[i%3]);
const d=JSON.parse(s).sort((a,b)=>a[0]<b[0]?-1:1);const c=document.getElementById('c'),x=c.getContext('2d');const W=900,H=400,L=60;
const px=i=>L+i*(W-L-20)/(d.length-1);x.fillStyle='#2a6';d.forEach((p,i)=>{{x.beginPath();x.arc(px(i),H-40-p[1]/400,4,0,7);x.fill();}});
const tip=document.getElementById('tip');c.addEventListener('mousemove',e=>{{const r=c.getBoundingClientRect(),mx=e.clientX-r.left;let bi=0,bd=1e9;
d.forEach((p,i)=>{{const dd=Math.abs(px(i)-mx);if(dd<bd){{bd=dd;bi=i}}}});if(bd<12){{tip.style.display='block';tip.textContent=d[bi][0]+' — Revenue: $'+d[bi][1].toLocaleString('en-US');}}else tip.style.display='none';}});}})();"""
    return page(f'<canvas id="c" width="900" height="400"></canvas><div id="tip" role="tooltip" style="display:none;position:absolute"></div><script>{js}</script>', aid)


def _num_svg(x: int) -> str:
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" width="120" height="30"><rect width="120" height="30" fill="white"/>'
           f'<text x="6" y="22" font-family="DejaVu Sans, Arial" font-size="20" fill="black">${x:,}</text></svg>')
    return "data:image/svg+xml;base64," + base64.b64encode(svg.encode()).decode()


def fx_imgbar(v, aid):
    """Like the 18 Dec chart: each point has a label, a coarse 'bucket' (bar height) and the exact value only as an
    image. The canvas also prints the student's email, which the privacy guard must keep away from the AI."""
    mx = max(v.values())
    pts = [{"label": k, "bucket": round(x / mx * 20), "img": _num_svg(x)} for k, x in v.items()]
    js = f"""const points={json.dumps(pts)};
const c=document.getElementById('c'),g=c.getContext('2d');g.fillStyle='#fff';g.fillRect(0,0,900,400);
points.forEach((p,i)=>{{g.fillStyle='#36c';g.fillRect(40+i*60,360-p.bucket*15,40,p.bucket*15);g.fillStyle='#000';g.font='14px sans-serif';g.fillText(p.label,44+i*60,380);}});
g.font='16px sans-serif';g.fillText('Signed in as {FAKE_EMAIL}',40,30);
const tip=document.getElementById('tip');c.addEventListener('mousemove',e=>{{const r=c.getBoundingClientRect(),i=Math.floor((e.clientX-r.left-40)/60);
if(i>=0&&i<points.length){{tip.style.display='block';tip.innerHTML='<img src="'+points[i].img+'">';}}else tip.style.display='none';}});"""
    return page(f'<canvas id="c" width="900" height="400"></canvas><div id="tip" role="tooltip" style="display:none;position:absolute"></div><script>{js}</script>', aid)


FIXTURES = {"jsondom": fx_jsondom, "network": fx_network, "chartlib": fx_chartlib, "svg": fx_svg, "canvas": fx_canvas,
            "imgbar": fx_imgbar}


class FakeGA6:
    def __init__(self, fixture: str, values: dict, aid: str, repo_dir: Path | None = None):
        self.fixture, self.values, self.aid, self.repo_dir = fixture, values, aid, repo_dir
        self.best, self.active, self.submits = 0.0, True, []
        self.deadline_ms = int((time.time() + 1800) * 1000)  # numeric ms deadline: the format the first agent choked on
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, body, ct="application/json"):
                b = body.encode() if isinstance(body, str) else body
                self.send_response(code)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self):
                u = urllib.parse.urlsplit(self.path)
                q = urllib.parse.parse_qs(u.query)
                authed = q.get("email", [""])[0] == FAKE_EMAIL and q.get("quizSign", [""])[0] == urllib.parse.unquote(FAKE_SIGN)
                if u.path == "/night-chart-status":
                    if not authed:
                        return self._send(403, '{"error":"bad sign"}')
                    return self._send(200, json.dumps({"active": fake.active, "deadline": fake.deadline_ms, "score": fake.best, "history": []}))
                if u.path == "/questionData":
                    if not fake.active:
                        return self._send(404, '{"error":"No chart is currently available."}')
                    return self._send(200, FIXTURES[fake.fixture](fake.values, fake.aid), "text/html")
                if u.path == "/chart-data.json":
                    return self._send(200, json.dumps({"assignment": fake.aid, "points": [{"d": k, "rev": x} for k, x in fake.values.items()]}))
                if u.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", "https://example.com/")
                    self.end_headers()
                    return
                return self._send(404, "{}")

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                sha = body["url"].split("/blob/")[1].split("/")[0]
                rep = json.loads(subprocess.run(["git", "-C", str(fake.repo_dir), "show", f"{sha}:report.json"], capture_output=True, text=True).stdout)
                correct = sum(1 for k, x in fake.values.items() if rep["values"].get(k) == x) if rep.get("assignment") == fake.aid else 0
                fake.best = max(fake.best, correct / len(fake.values))
                fake.submits.append(body["url"])
                return self._send(200, json.dumps({"correct": correct, "total": len(fake.values), "score": fake.best}))

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def link(self) -> str:
        return f"http://127.0.0.1:{self.port}/questionData?" + urllib.parse.urlencode(
            {"email": FAKE_EMAIL, "quizSign": urllib.parse.unquote(FAKE_SIGN), "questionId": "q-night-chart-server"})

    def close(self):
        self.server.shutdown()


@pytest.fixture
def git_repo(tmp_path):
    bare = tmp_path / "remote.git"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(bare)], check=True)
    work = tmp_path / "work"
    subprocess.run(["git", "clone", "-q", str(bare), str(work)], check=True, capture_output=True)
    for k, v in (("user.name", "test-bot"), ("user.email", "1+test-bot@users.noreply.github.com")):
        subprocess.run(["git", "-C", str(work), "config", k, v], check=True)
    (work / "README.md").write_text("init\n")
    subprocess.run(["git", "-C", str(work), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(work), "commit", "-qm", "init"], check=True)
    subprocess.run(["git", "-C", str(work), "push", "-q", "origin", "HEAD:main"], check=True, capture_output=True)
    return work


@pytest.fixture
def settings_for(tmp_path, monkeypatch):
    def make(fake: FakeGA6, repo: Path, **over):
        from ga6agent.config import load
        monkeypatch.setenv("GA6_CHART_LINK", fake.link)
        monkeypatch.setenv("GA6_TEST_MODE", "1")
        s = load(repo_dir=repo, runtime_dir=tmp_path / "runtime", push=True, verify_public=False, **over)
        s.ensure_dirs()
        return s
    return make
