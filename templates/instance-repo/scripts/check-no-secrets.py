#!/usr/bin/env python3
"""Zero-credential guard for private OPL cluster instance repositories."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", ".rendered", "__pycache__", ".venv", "venv"}

PATTERNS = [
    ("pem_private_key", re.compile(" ".join(("-----BEGIN", "(?:[A-Z0-9]+ )?PRIVATE", "KEY-----")))),
    ("api_secret_token", re.compile(r"\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|xox[baprs]-[A-Za-z0-9-]{20,})\b")),
    ("inline_smtp_or_db_password", re.compile(r"(?i)\b(?:smtp_password|ldap_bind_password|api_secret)\s*[:=]\s*['\"][^'\"]{6,}['\"]")),
]


def main() -> int:
    checked = 0
    hits = []
    for cur, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in sorted(filenames):
            fp = Path(cur) / fn
            if fp.resolve() == Path(__file__).resolve():
                continue
            try:
                text = fp.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            checked += 1
            for label, pat in PATTERNS:
                if pat.search(text):
                    hits.append({"file": fp.relative_to(ROOT).as_posix(), "rule": label})
    if hits:
        sys.stderr.write("Secret check FAILED:\n" + json.dumps(hits, indent=2) + "\n")
        return 1
    print(json.dumps({"ok": True, "checkedFiles": checked, "secrets": 0}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
