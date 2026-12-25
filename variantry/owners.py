"""Who owns a fix: GitHub CODEOWNERS semantics (last matching pattern wins).

Patterns: `*`, `*.ext`, `/dir/` (anchored), `dir/` (any depth), `/path/file`,
`docs/**`, `**/logs`. A line with a pattern and no owners un-assigns.
"""
from __future__ import annotations

import fnmatch
import re
from pathlib import Path


def parse(text: str) -> list[tuple[str, list[str]]]:
    rules = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip() if not line.lstrip().startswith("\\#") else line.strip()
        if not line:
            continue
        parts = line.split()
        rules.append((parts[0], parts[1:]))
    return rules


def _match(pattern: str, path: str) -> bool:
    path = path.lstrip("/")
    anchored = pattern.startswith("/") or "/" in pattern.rstrip("/")
    pat = pattern.lstrip("/")
    if pat.endswith("/"):
        pat += "**"
    rx = re.escape(pat).replace(r"\*\*/", "(?:.*/)?").replace(r"\*\*", ".*").replace(r"\*", "[^/]*").replace(r"\?", "[^/]")
    if anchored:
        return re.fullmatch(rx, path) is not None or re.fullmatch(rx + "(?:/.*)?", path) is not None
    return any(re.fullmatch(rx + "(?:/.*)?", "/".join(path.split("/")[i:])) for i in range(len(path.split("/"))))


def owners_for(rules, path: str) -> list[str]:
    found = []
    for pat, who in rules:
        if _match(pat, path):
            found = who
    return found


def load(root: str):
    for cand in ("CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS"):
        p = Path(root, cand)
        if p.exists():
            return parse(p.read_text())
    return []
