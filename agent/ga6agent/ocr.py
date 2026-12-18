"""Local OCR (tesseract) for images captured from the chart page.

Two jobs:
  * screen(): fail-closed privacy guard. Every captured PNG is OCR'd; any image whose text contains a secret (the
    student's email, the sign token, a sign-in link) is deleted before anything else - including the AI - sees it.
  * digits(): reads the number printed in a small image (e.g. a value label embedded as a picture), for tier 6.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .redaction import SecretRedactor


def available() -> bool:
    return shutil.which("tesseract") is not None


def _run(path: Path, *args: str) -> str:
    try:
        r = subprocess.run(["tesseract", str(path), "stdout", *args], capture_output=True, text=True, timeout=60)
        return r.stdout
    except Exception:
        return ""


def text(path: Path) -> str:
    """Sparse-text OCR at 2x scale (small page text is read more reliably when enlarged)."""
    try:
        from PIL import Image
        import tempfile
        im = Image.open(path)
        if im.width < 2400:
            with tempfile.NamedTemporaryFile(suffix=".png", dir=path.parent, delete=True) as tmp:
                im.convert("RGB").resize((im.width * 2, im.height * 2), Image.LANCZOS).save(tmp.name)
                return _run(Path(tmp.name), "--psm", "11") + "\n" + _run(path, "--psm", "11")
    except Exception:
        pass
    return _run(path, "--psm", "11")


def digits(path: Path) -> str:
    out = _run(path, "--psm", "7", "-c", "tessedit_char_whitelist=0123456789$,.-")
    return re.sub(r"\s+", "", out)


EMAILISH = re.compile(r"@|[\w.+-]+@[\w-]+|ds\.study|iitm|quiz|\bsign|v2\.\d{6,}", re.I)


def _leaks(t: str, redactor: SecretRedactor) -> bool:
    try:
        redactor.assert_no_secrets(t, "image text")
    except Exception:
        return True
    return bool(re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", t))


def mask_secret_lines(path: Path, redactor: SecretRedactor) -> bool:
    """Paints over every OCR line that contains a secret or anything email-like. Returns True if it masked something."""
    from PIL import Image, ImageDraw

    tsv = _run(path, "--psm", "11", "tsv")
    lines: dict[tuple, list] = {}
    for row in tsv.splitlines()[1:]:
        f = row.split("\t")
        if len(f) < 12 or not f[11].strip():
            continue
        key = (f[2], f[3], f[4])  # block, paragraph, line
        lines.setdefault(key, []).append((int(f[6]), int(f[7]), int(f[8]), int(f[9]), f[11]))
    boxes = []
    for words in lines.values():
        txt = " ".join(w[4] for w in words)
        if _leaks(txt, redactor) or EMAILISH.search(txt):
            x0 = min(w[0] for w in words); y0 = min(w[1] for w in words)
            x1 = max(w[0] + w[2] for w in words); y1 = max(w[1] + w[3] for w in words)
            boxes.append((x0 - 8, y0 - 6, x1 + 8, y1 + 6))
    if not boxes:
        return False
    im = Image.open(path).convert("RGB")
    d = ImageDraw.Draw(im)
    for b in boxes:
        d.rectangle(b, fill=(0, 0, 0))
    im.save(path)
    return True


def screen(dump, shots: Path, redactor: SecretRedactor, log=None) -> None:
    """Deletes captured images that show a secret; records OCR digits for images tied to a date code.
    Without tesseract nothing can be checked, so every non-embedded image (crops of the live page) is dropped."""
    if not dump.images:
        return
    if not available():
        keep = [im for im in dump.images if im["source"].startswith("image embedded")]
        for im in dump.images:
            if im not in keep:
                (shots / im["file"]).unlink(missing_ok=True)
        dump.images = keep
        if log:
            log("images_screened", kept=len(keep), dropped="all page crops (no tesseract)")
        return

    def one(im):
        p = shots / im["file"]
        t = text(p)
        if _leaks(t, redactor):
            # Page crops may show the signed-in email near the chart: black out those lines, then re-check.
            try:
                if not im["source"].startswith("crop") or not mask_secret_lines(p, redactor) or _leaks(text(p), redactor):
                    return im, False
            except Exception:
                return im, False
            im["masked"] = True
        if im.get("near_code"):
            im["ocr_digits"] = digits(p)
        return im, True

    with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 2)) as ex:
        results = list(ex.map(one, dump.images))
    kept, dropped = [], 0
    for im, ok in results:
        if ok:
            kept.append(im)
        else:
            dropped += 1
            (shots / im["file"]).unlink(missing_ok=True)
    dump.images = kept
    if log:
        log("images_screened", kept=len(kept), dropped=dropped)
