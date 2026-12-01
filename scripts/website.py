#!/usr/bin/env python3
"""Keeps website/ in step with a release. See website/UPDATING.md.

    python3 scripts/website.py sync              copy the screenshots the pages use from
                                                 docs/screenshots/, delete unused copies and stamp
                                                 every image URL with ?v=<content hash>
    python3 scripts/website.py check             fail on anything stale or broken
    python3 scripts/website.py check --offline   the same, without asking GitHub about the release
    python3 scripts/website.py check --live      also compare the deployed site with this checkout
"""

import hashlib
import json
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SITE = ROOT / "website"
DOCS = ROOT / "docs/screenshots"
SHOTS = SITE / "assets/img/shots"
REPO = "framedparadox/keystore-studio"
URL = "https://keystore-studio.app/"
SHOT_REF = re.compile(r"assets/img/shots/([A-Za-z0-9_-]+\.png)(?:\?v=([0-9a-f]+))?")
# Release files the pages deliberately do not link: unsigned MSIX packages cannot be installed.
NOT_OFFERED = (".msix",)

errors: list[str] = []
notes: list[str] = []


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def pages() -> list[Path]:
    return sorted(p for p in SITE.rglob("*.html"))


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()[:8]


def referenced_shots() -> set[str]:
    return {m.group(1) for p in pages() for m in SHOT_REF.finditer(read(p))}


def sync() -> int:
    used = referenced_shots()
    missing = sorted(n for n in used if not (DOCS / n).is_file())
    if missing:
        print("Not in docs/screenshots/ (rename the reference):", ", ".join(missing))
        return 1
    SHOTS.mkdir(parents=True, exist_ok=True)
    for name in sorted(used):
        shutil.copyfile(DOCS / name, SHOTS / name)
    for stale in SHOTS.glob("*.png"):
        if stale.name not in used:
            stale.unlink()
            print("removed unused", stale.name)
    for page in pages():
        old = read(page)
        new = SHOT_REF.sub(lambda m: f"assets/img/shots/{m.group(1)}?v={digest(SHOTS / m.group(1))}", old)
        if new != old:
            page.write_text(new, encoding="utf-8")
            print("stamped", page.relative_to(ROOT))
    print(f"{len(used)} screenshots in step with docs/screenshots/")
    return 0


def app_version() -> str:
    version = json.loads(read(ROOT / "src-tauri/tauri.conf.json"))["version"]
    if json.loads(read(ROOT / "package.json"))["version"] != version:
        errors.append("package.json and tauri.conf.json disagree on the version")
    if not re.search(rf'^version = "{re.escape(version)}"', read(ROOT / "src-tauri/Cargo.toml"), re.M):
        errors.append("Cargo.toml and tauri.conf.json disagree on the version")
    return version


def check_shots() -> None:
    used = referenced_shots()
    for page in pages():
        for name, stamp in SHOT_REF.findall(read(page)):
            copy = SHOTS / name
            if not copy.is_file():
                errors.append(f"{page.relative_to(SITE)}: missing image {name}")
            elif stamp != digest(copy):
                errors.append(f"{page.relative_to(SITE)}: {name} has a missing or old ?v= stamp (run sync)")
    for name in sorted(used):
        if (SHOTS / name).is_file() and (not (DOCS / name).is_file() or digest(DOCS / name) != digest(SHOTS / name)):
            errors.append(f"{name} differs from docs/screenshots/ (run sync)")
    for extra in sorted({p.name for p in SHOTS.glob("*.png")} - used):
        errors.append(f"unused screenshot copy {extra} (run sync)")
    for name in sorted(set(re.findall(r"docs/screenshots/([A-Za-z0-9_-]+\.png)", read(ROOT / "README.md"))) - used):
        errors.append(f"the README shows {name} but no page does")


def check_version(v: str) -> None:
    esc = re.escape(v)
    # (file, pattern that must match, what it is)
    required = [
        ("index.html", rf'"softwareVersion": "{esc}"', "JSON-LD softwareVersion"),
        ("index.html", rf'hero-kicker-ver">Version {esc}<', "hero version"),
        ("index.html", rf'id="specs-title"[^>]*>Keystore Studio {esc}<', "specs heading"),
        ("index.html", rf"<dt>Version</dt><dd>{esc}</dd>", "specs version row"),
        ("index.html", rf"Version {esc} · <a", "closing call to action"),
        ("downloads/index.html", rf"<title>Download Keystore Studio {esc} ", "page title"),
        ("downloads/index.html", rf'subnav-title">Keystore Studio {esc}<', "sub-navigation"),
        ("downloads/index.html", rf"What's new in {esc}\.", "release notes heading"),
        ("changelog/index.html", rf'x-latest-k">Version</span>{esc}<', "Latest card"),
        ("changelog/index.html", rf'<article class="x-release" id="v{esc}"', "release article"),
        ("changelog/feed.xml", rf"<id>{re.escape(URL)}changelog/#v{esc}</id>", "feed entry"),
        ("feedback/index.html", rf'name="version" type="text" value="{esc}"', "form default"),
        ("apps/index.html", rf"What's new in {esc}<", "closing link"),
        ("assets/js/iso.js", rf'const VERSION = "{esc}";', "downloads illustration"),
    ]
    for file, pattern, what in required:
        if not re.search(pattern, read(SITE / file)):
            errors.append(f"{file}: {what} does not say {v}")

    key = lambda s: tuple(int(x) for x in s.split("."))
    for path in pages() + sorted((SITE / "assets/js").glob("*.js")):
        text = read(path)
        rel = path.relative_to(SITE)
        for other in sorted(set(re.findall(r"releases/download/v(\d+\.\d+\.\d+)/", text)) - {v}):
            errors.append(f"{rel}: still links to {other} files")
        for marked in sorted(set(re.findall(r'class="ver">(\d+\.\d+\.\d+)<', text))):
            if key(marked) <= key(v):
                errors.append(f'{rel}: released features are still marked <span class="ver">{marked}</span>')
        if re.search(r"not (yet )?released", text, re.I):
            errors.append(f'{rel}: says "not released"')
        if str(rel) not in ("changelog/index.html",):
            for n, line in enumerate(text.splitlines(), 1):
                old = [o for o in re.findall(r"(?<![\d.])1\.\d+\.\d+(?![\d.])", line) if key(o) < key(v)]
                if old:
                    notes.append(f"{rel}:{n} mentions {', '.join(sorted(set(old)))}: {line.strip()[:90]}")


def check_release(v: str) -> None:
    try:
        out = subprocess.run(
            ["gh", "release", "view", f"v{v}", "-R", REPO, "--json", "isDraft,assets"],
            capture_output=True, text=True, check=True, timeout=60,
        ).stdout
    except (OSError, subprocess.SubprocessError) as e:
        errors.append(f"could not read the v{v} release with gh: {getattr(e, 'stderr', e)}".strip())
        return
    release = json.loads(out)
    if release["isDraft"]:
        errors.append(f"release v{v} is still a draft")
    sizes = {a["name"]: a["size"] for a in release["assets"]}
    linked: set[str] = set()
    for page in pages():
        text = read(page)
        rel = page.relative_to(SITE)
        names = set(re.findall(rf'releases/download/v{re.escape(v)}/([^"\s<]+)', text))
        linked |= names
        for name in sorted(names - sizes.keys()):
            errors.append(f"{rel}: links to {name}, which is not on the release")
        shown = re.findall(r'aria-label="Download ([^"]+)">([\d.]+) MB<', text)
        shown += re.findall(r"<code>([^<]+)</code> · ([\d.]+) MB", text)
        for name, mb in shown:
            if name in sizes and f"{sizes[name] / 1e6:.1f}" != f"{float(mb):.1f}":
                errors.append(f"{rel}: {name} is {sizes[name] / 1e6:.1f} MB, the page says {mb} MB")
    for name in sorted(sizes.keys() - linked):
        if not name.endswith(NOT_OFFERED):
            errors.append(f"release file {name} is not offered on any page")


def check_links() -> None:
    ids = {p: set(re.findall(r'\sid="([^"]+)"', read(p))) for p in pages()}
    for page in pages():
        text = re.sub(r"<!--.*?-->", "", read(page), flags=re.S)
        for ref in re.findall(r'\s(?:href|src)="([^"]*)"', text):
            if re.match(r"[a-z][a-z0-9+.-]*:|//", ref):
                continue
            target, _, anchor = ref.partition("#")
            target = target.partition("?")[0]
            if not target:
                dest = page
            else:
                base = SITE if target.startswith("/") else page.parent
                dest = (base / target.lstrip("/")).resolve()
                if dest.is_dir():
                    dest = dest / "index.html"
            if not dest.is_file():
                errors.append(f"{page.relative_to(SITE)}: broken link {ref}")
            elif anchor and dest in ids and anchor not in ids[dest] and not anchor.startswith(("g-", "i-")):
                errors.append(f"{page.relative_to(SITE)}: no #{anchor} in {dest.relative_to(SITE)}")


def check_files() -> None:
    # Both XML files are our own, from this checkout, so the standard parser is enough.
    for name in ("sitemap.xml", "changelog/feed.xml"):
        try:
            ET.fromstring((SITE / name).read_bytes())
        except ET.ParseError as e:
            errors.append(f"{name}: invalid XML: {e}")
    for page in pages():
        for block in re.findall(r'<script type="application/ld\+json">(.*?)</script>', read(page), re.S):
            try:
                json.loads(block)
            except json.JSONDecodeError as e:
                errors.append(f"{page.relative_to(SITE)}: invalid JSON-LD: {e}")
    ignored = read(SITE / ".assetsignore").split()
    for name in ("README.md", "UPDATING.md"):
        if name not in ignored:
            errors.append(f".assetsignore: {name} would be published")
    for loc in re.findall(r"<loc>([^<]+)</loc>", read(SITE / "sitemap.xml")):
        if not (SITE / loc.removeprefix(URL) / "index.html").is_file():
            errors.append(f"sitemap.xml: no page for {loc}")


def check_live() -> None:
    files = [p for p in pages() if p.name == "index.html"] + [SITE / "sitemap.xml", SITE / "changelog/feed.xml"]
    files += sorted(SHOTS.glob("*.png")) + sorted((SITE / "assets").rglob("*.js")) + sorted((SITE / "assets").rglob("*.css"))
    for path in files:
        rel = path.relative_to(SITE).as_posix()
        url = URL + (rel.removesuffix("index.html"))
        if path.suffix == ".png":
            url += "?v=" + digest(path)
        got = subprocess.run(["curl", "-fsS", "-m", "30", url], capture_output=True)
        if got.returncode or got.stdout != path.read_bytes():
            errors.append(f"deployed {rel} differs from this checkout")


def main() -> int:
    args = sys.argv[1:]
    if args == ["sync"]:
        return sync()
    if not args or args[0] != "check" or set(args[1:]) - {"--offline", "--live"}:
        print(__doc__)
        return 2
    v = app_version()
    check_shots()
    check_version(v)
    check_links()
    check_files()
    if "--offline" not in args:
        check_release(v)
    if "--live" in args:
        check_live()
    if notes:
        print("Older versions mentioned (check each is meant historically):")
        print("\n".join("  " + n for n in notes))
    if errors:
        print(f"\n{len(errors)} problem(s):")
        print("\n".join("  " + e for e in errors))
        return 1
    print(f"\nWebsite is in step with {v}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
