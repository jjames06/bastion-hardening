#!/usr/bin/env python3
"""Fail when a tracked text file contains an em dash or an en dash.

Company rule: no em dashes (code point 0x2014) and no en dashes (0x2013)
anywhere, in code, docs, copy or data we write. Run from the repository root:

    python -I scripts/check_dashes.py

Files we keep on purpose (third-party data copied word for word, archived
backups) are listed in .dash-allowlist at the repository root, one path or
glob per line, each followed by "#" and a reason. Blank lines and lines that
start with "#" are ignored. An entry that matches no tracked file is an
error, so the list cannot quietly go stale.

Exit codes: 0 clean, 1 dashes found or allowlist problem, 2 could not run.
Standard library only, so it runs the same on Windows, Linux and macOS.
"""

from __future__ import annotations

import fnmatch
import subprocess
import sys
from pathlib import Path

EM = chr(0x2014)
EN = chr(0x2013)
ALLOWLIST = ".dash-allowlist"
SKIP_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".avif", ".bmp",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".zip", ".gz", ".7z", ".exe", ".dll", ".pdb", ".msi", ".pdf",
    ".snk", ".pfx", ".cer",
}
SKIP_NAMES = {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "packages.lock.json"}


def tracked_files(root: Path) -> list[str]:
    try:
        out = subprocess.run(
            ["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True
        ).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"check_dashes: could not list tracked files with git: {exc}", file=sys.stderr)
        sys.exit(2)
    files = [p for p in out.decode("utf-8").split("\0") if p]
    if not files:
        # A check that looked at nothing must not report clean.
        print("check_dashes: git listed no tracked files here; run it from the repository root", file=sys.stderr)
        sys.exit(2)
    return files


def read_allowlist(root: Path) -> list[tuple[str, int]]:
    path = root / ALLOWLIST
    if not path.exists():
        return []
    entries: list[tuple[str, int]] = []
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if "#" not in raw or not raw.split("#", 1)[1].strip():
            print(f"{ALLOWLIST}:{number}: add a reason after '#' for {line!r}")
            sys.exit(1)
        entries.append((line.replace("\\", "/"), number))
    return entries


def main() -> int:
    # Report lines in any language without crashing a Windows console.
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    root = Path.cwd()
    files = tracked_files(root)
    allow = read_allowlist(root)

    problems = 0
    for pattern, number in allow:
        if not any(fnmatch.fnmatchcase(f, pattern) for f in files):
            print(f"{ALLOWLIST}:{number}: {pattern!r} matches no tracked file; remove it")
            problems += 1

    scanned = 0
    unreadable: list[str] = []
    for rel in files:
        p = Path(rel)
        if p.suffix.lower() in SKIP_SUFFIXES or p.name in SKIP_NAMES:
            continue
        if any(fnmatch.fnmatchcase(rel, pattern) for pattern, _ in allow):
            continue
        try:
            raw = (root / rel).read_bytes()
        except OSError as exc:
            print(f"check_dashes: could not read {rel}: {exc}", file=sys.stderr)
            return 2
        utf16 = raw.startswith((b"\xff\xfe", b"\xfe\xff"))
        if b"\0" in raw[:8000] and not utf16:
            continue  # binary file
        try:
            # Windows PowerShell often saves UTF-16 with a byte order mark.
            text = raw.decode("utf-16") if utf16 else raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            unreadable.append(rel)
            continue
        scanned += 1
        for number, line in enumerate(text.splitlines(), start=1):
            if EM in line or EN in line:
                shown = line.strip().replace(EM, "<EM DASH>").replace(EN, "<EN DASH>")
                print(f"{rel}:{number}: {shown[:160]}")
                problems += 1

    for rel in unreadable:
        print(f"{rel}: not UTF-8 or UTF-16 text, so it could not be checked; "
              "save it as UTF-8 or allowlist it with a reason")
        problems += 1
    if scanned == 0:
        print("check_dashes: no text files were scanned, so nothing was checked", file=sys.stderr)
        return 2
    if problems:
        print(f"\ncheck_dashes: {problems} problem(s). Reword without em or en dashes "
              "(a comma, colon, parentheses, 'to' for ranges, or two sentences).")
        return 1
    print(f"check_dashes: clean ({scanned} text files scanned, {len(allow)} allowlisted).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
