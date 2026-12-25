#!/usr/bin/env python3
"""Build src/vendor/icons.svg — an SVG sprite with only the icons the app uses.

Icons are referenced in code as "lucide:<name>" (Lucide, ISC licence),
"si:<slug>" (Simple Icons, CC0) or "deck:<name>" (our own, assets/icons). This scans the frontend and the Rust taxonomy
/ playbook for those references and packs the matching SVGs as <symbol>s.

    python3 tools/gen-icons.py [--lucide DIR] [--si DIR]

Without the --dirs it downloads the pinned npm packages into a temp folder.
"""
import argparse, io, os, re, sys, tarfile, tempfile, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LUCIDE = "https://registry.npmjs.org/lucide-static/-/lucide-static-1.87.0.tgz"
SIMPLE = "https://registry.npmjs.org/simple-icons/-/simple-icons-16.39.0.tgz"
REF = re.compile(r"\b(lucide|si|deck):([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)")


def fetch(url, dest):
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "cvedeck-build"})) as r:
        tarfile.open(fileobj=io.BytesIO(r.read()), mode="r:gz").extractall(dest, filter="data")
    return Path(dest) / "package" / "icons"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lucide")
    ap.add_argument("--si")
    a = ap.parse_args()
    tmp = tempfile.mkdtemp()
    lucide = Path(a.lucide) if a.lucide else fetch(LUCIDE, os.path.join(tmp, "l"))
    si = Path(a.si) if a.si else fetch(SIMPLE, os.path.join(tmp, "s"))

    files = list((ROOT / "src" / "js").rglob("*.js")) + list((ROOT / "src" / "data").glob("*.json")) + [
        ROOT / "src-tauri" / "src" / "taxonomy.rs",
        ROOT / "src-tauri" / "src" / "playbook.rs",
    ]
    refs = set()
    for f in files:
        if f.exists():
            refs.update(REF.findall(f.read_text(encoding="utf-8")))
    # always-available fallbacks
    refs |= {("lucide", "circle"), ("lucide", "shield-alert")}

    out, missing = [], []
    for kind, name in sorted(refs):
        src = {"lucide": lucide, "si": si, "deck": ROOT / "assets" / "icons"}[kind] / f"{name}.svg"
        if not src.exists():
            missing.append(f"{kind}:{name}")
            continue
        svg = src.read_text(encoding="utf-8")
        inner = re.sub(r"^.*?<svg[^>]*>|</svg>\s*$", "", svg, flags=re.S).strip()
        inner = re.sub(r"<title>.*?</title>", "", inner, flags=re.S)
        if kind == "lucide":
            attrs = 'fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"'
        elif kind == "si":
            attrs = 'fill="currentColor"'
        else:
            attrs = ""  # our icons carry their own paint
        out.append(f'<symbol id="{kind}-{name}" viewBox="0 0 24 24" {attrs}>{inner}</symbol>')
    dest = ROOT / "src" / "vendor" / "icons.svg"
    dest.write_text('<svg xmlns="http://www.w3.org/2000/svg">' + "".join(out) + "</svg>\n", encoding="utf-8")
    print(f"{len(out)} icons -> {dest.relative_to(ROOT)}")
    if missing:
        print("MISSING:", ", ".join(missing), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
