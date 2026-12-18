#!/usr/bin/env python3
"""Unfooled Guard: find secrets and personal data before you publish them.

One file, no dependencies, no network. Nothing leaves your computer.

  python3 guard.py .             scan a folder or file
  python3 guard.py --history .   scan every commit in a git repo
  python3 guard.py --staged      scan what you are about to commit

Exit code: 0 = clean, 1 = findings, 2 = could not scan.
"""
import argparse
import os
import re
import subprocess
import sys

__version__ = "0.1.0"

MAX_BYTES = 10 * 1024 * 1024
SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", "dist", "build", ".next"}
IGNORE_MARK = "unfooled:ignore"

SECRETS = [
    ("Private key", re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----")),
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})")),
    ("AI provider key", re.compile(r"\bsk-(?:ant-|proj-|or-v1-)?[A-Za-z0-9_-]{32,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}")),
    ("Stripe live key", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{20,}")),
    ("Slack token", re.compile(r"\bxox[abprs]-[0-9A-Za-z-]{20,}")),
    ("Database URL with password", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s:/@]*:[^\s@/]{3,}@")),
]
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
SAFE_DOMAINS = {"example.com", "example.org", "example.net", "users.noreply.github.com"}
SAFE_TLDS = (".example", ".test", ".invalid", ".localhost")  # reserved for documentation (RFC 2606)
CARD = re.compile(r"(?<![\d.])(?:\d[ -]?){12,18}\d(?![\d.])")
PII_FIELDS = {
    "name": r"first_?name|last_?name|full_?name|customer_?name",
    "address": r"address_?[12]?|street|post_?code|zip_?code",
    "phone": r"phone|mobile|telephone",
    "email": r"e?mail",
    "birth date": r"dob|birth_?date|date_of_birth",
    "government id": r"ssn|passport|national_id|nid",
}
PII_FIELDS = {k: re.compile(r"(?<![a-z])(?:%s)(?![a-z])" % v, re.I) for k, v in PII_FIELDS.items()}
DATA_EXT = {".csv", ".tsv", ".ipynb", ".sql"}


def luhn(digits):
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def mask(value):
    return value[:4] + "*" * 6


def scan_text(text, path):
    """Return a list of (path, line, problem, masked_preview)."""
    found = []
    for no, line in enumerate(text.splitlines(), 1):
        if IGNORE_MARK in line:
            continue
        for label, rx in SECRETS:
            for m in rx.finditer(line):
                found.append((path, no, label, mask(m.group())))
        for m in EMAIL.finditer(line):
            dom = m.group(1).lower()
            if dom not in SAFE_DOMAINS and not dom.endswith(SAFE_TLDS):
                found.append((path, no, "Email address", mask(m.group())))
        for m in CARD.finditer(line):
            d = re.sub(r"[ -]", "", m.group())
            if d[0] in "3456" and len(set(d)) > 1 and luhn(d):
                found.append((path, no, "Possible card number", mask(d)))
    ext = os.path.splitext(path)[1].lower()
    if ext in DATA_EXT:
        head = text if ext in {".ipynb", ".sql"} else text[:2000].split("\n", 1)[0]
        kinds = [k for k, rx in PII_FIELDS.items() if rx.search(head)]
        if len(kinds) >= 2:
            found.append((path, 1, "Looks like personal records", "fields: " + ", ".join(kinds)))
    return found


def decode(raw):
    if len(raw) > MAX_BYTES or b"\0" in raw[:4096]:
        return None
    return raw.decode("utf-8", "replace")


def scan_path(root):
    if os.path.isfile(root):
        paths = [root]
    elif os.path.isdir(root):
        paths = []
        for base, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            paths += [os.path.join(base, f) for f in sorted(files)]
    else:
        raise OSError("no such file or folder: " + root)
    found = []
    for p in paths:
        if os.path.islink(p) or not os.path.isfile(p):
            continue
        with open(p, "rb") as fh:
            text = decode(fh.read(MAX_BYTES + 1))
        if text is not None:
            found += scan_text(text, os.path.relpath(p))
    return found


def git(repo, *args):
    r = subprocess.run(["git", "-C", repo, *args], capture_output=True)
    if r.returncode:
        raise OSError(r.stderr.decode(errors="replace").strip())
    return r.stdout


def scan_history(repo):
    found, seen = [], set()
    for row in git(repo, "rev-list", "--objects", "--all").decode(errors="replace").splitlines():
        sha, _, path = row.partition(" ")
        if not path or sha in seen:
            continue
        seen.add(sha)
        if git(repo, "cat-file", "-t", sha).strip() != b"blob":
            continue
        if int(git(repo, "cat-file", "-s", sha)) > MAX_BYTES:
            continue
        text = decode(git(repo, "cat-file", "blob", sha))
        if text is not None:
            found += [(f"{p}  (object {sha[:7]})", n, l, v) for p, n, l, v in scan_text(text, path)]
    return found


def scan_staged(repo):
    found = []
    names = git(repo, "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR")
    for name in filter(None, names.decode(errors="replace").split("\0")):
        text = decode(git(repo, "show", ":" + name))
        if text is not None:
            found += scan_text(text, name)
    return found


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path", nargs="?", default=".")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--history", action="store_true", help="scan all commits, including deleted files")
    mode.add_argument("--staged", action="store_true", help="scan files staged for commit")
    a = ap.parse_args(argv)
    scan = scan_history if a.history else scan_staged if a.staged else scan_path
    try:
        found = scan(a.path)
    except OSError as e:
        print(f"Could not scan: {e}", file=sys.stderr)
        return 2
    if not found:
        print("Unfooled: nothing found.")
        return 0
    for path, line, label, preview in found[:200]:
        safe = "".join(c if c.isprintable() else "?" for c in f"{path}:{line}")
        print(f"  {label:<28} {safe}   {preview}")
    if len(found) > 200:
        print(f"  ... and {len(found) - 200} more")
    print(f"\nUnfooled: {len(found)} possible leak(s). Check them before you publish.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
