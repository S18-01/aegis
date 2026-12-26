"""Language-neutral call facts for Go and Java, and the matcher over them.

Python is matched directly on its AST (variantry.detector). Go and Java go
through small front ends that use each language's own parser (go/ast; the
JDK's javac tree API) and emit the same fact shape, so one detector language,
one synthesizer, one gate and one eval harness cover all three.

Fact: {file, line, callee, method?, kwargs?, args:[Value], spread?, bound_to?, later_calls?, snippet}
Value: {is_const, const} | {name} | {formatted} | {tainted}

Go struct literals (tls.Config{InsecureSkipVerify: true}) appear as callee
"crypto/tls.Config{}" with their fields as kwargs. Java constructors appear as
"<type>.<init>". `after: {"missing_call": ".setFeature"}` matches a value that is
bound to a variable on which that method is never called in the same scope.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from .detector import Match

ROOT = Path(__file__).resolve().parent.parent
CACHE = Path(os.environ.get("VARIANTRY_CACHE", Path.home() / ".cache" / "variantry"))
EXT = {".go": "go", ".java": "java", ".py": "python"}


def lang_of(path: str) -> str | None:
    return EXT.get(Path(path).suffix)


def _go_bin() -> str:
    src = ROOT / "frontends" / "go" / "main.go"
    h = hashlib.sha256(src.read_bytes()).hexdigest()[:12]
    out = CACHE / f"variantry-go-facts-{h}"
    if not out.exists():
        CACHE.mkdir(parents=True, exist_ok=True)
        subprocess.run(["go", "build", "-o", str(out), "."], cwd=src.parent, check=True,
                       env={**os.environ, "GOFLAGS": "-mod=mod", "CGO_ENABLED": "0"})
    return str(out)


def _java_cp() -> str:
    src = ROOT / "frontends" / "java" / "Facts.java"
    h = hashlib.sha256(src.read_bytes()).hexdigest()[:12]
    out = CACHE / f"java-{h}"
    if not (out / "Facts.class").exists():
        out.mkdir(parents=True, exist_ok=True)
        subprocess.run(["javac", "-d", str(out), str(src)], check=True, capture_output=True)
    return str(out)


def facts_for_files(paths: list[str], lang: str, batch: int = 200) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {p: [] for p in paths}
    if not paths:
        return out
    if lang == "go":
        cmd = [_go_bin()]
    elif lang == "java":
        cmd = ["java", "-Xss8m", "-cp", _java_cp(), "Facts"]
    else:
        raise ValueError(f"no fact front end for {lang}")
    for i in range(0, len(paths), batch):
        chunk = paths[i:i + batch]
        r = subprocess.run(cmd + chunk, capture_output=True, text=True)
        for line in r.stdout.splitlines():
            if line.startswith("{"):
                try:
                    f = json.loads(line)
                except json.JSONDecodeError:
                    continue  # a front end killed mid-line; the rest of the batch still counts
                f.pop("snippet", None) if len(f.get("snippet", "")) > 160 else None
                out.setdefault(f["file"], []).append(f)
    return out


def facts_for_source(source: str, lang: str, name: str = "src") -> list[dict]:
    suffix = {"go": ".go", "java": ".java"}[lang]
    with tempfile.TemporaryDirectory() as d:
        # Java wants the file named after its public class; the parser alone doesn't care.
        base = os.path.basename(name)  # name may be a nested path such as go/case/main.go
        p = os.path.join(d, base if base.endswith(suffix) else base + suffix)
        Path(p).write_text(source)
        facts = facts_for_files([p], lang)[p]
    for f in facts:
        f["file"] = name
    return facts


# ---------- matcher ----------

def _kw_ok(f: dict, name: str, cond: dict) -> bool:
    op, val = next(iter(cond.items()))
    kw = (f.get("kwargs") or {}).get(name)
    if op == "missing":
        return kw is None and not f.get("spread")
    if op == "equals":
        return kw is not None and kw.get("is_const", False) and kw.get("const") == val
    if op == "in":
        if kw is None:
            return False
        return (kw.get("const") in val) if kw.get("is_const") else (kw.get("name") in val)
    if op == "not_in":
        if kw is None:
            return not f.get("spread")
        if kw.get("is_const"):
            return kw.get("const") not in val
        return kw.get("name") not in val if kw.get("name") else True
    return False


def _arg_ok(f: dict, idx: int, cond: dict) -> bool:
    args = f.get("args") or []
    if idx >= len(args):
        return False
    a = args[idx]
    op, val = next(iter(cond.items()))
    if op == "non_constant":
        return not a.get("is_const", False)
    if op == "formatted":
        return bool(a.get("formatted"))
    if op == "tainted":
        return bool(a.get("tainted"))
    if op == "constant_in":
        return a.get("is_const", False) and a.get("const") in val
    return False


def _after_ok(f: dict, cond: dict) -> bool:
    op, val = next(iter(cond.items()))
    if op == "missing_call":
        if not f.get("bound_to"):
            return False  # not bound to a name: can't see what happens to it, don't claim
        return val not in (f.get("later_calls") or [])
    return False


def call_matches(det_calls: list[str], f: dict) -> bool:
    c = f["callee"]
    for w in det_calls:
        if w.startswith("."):
            if f.get("method") == w[1:] or c.endswith(w):
                return True
        elif c == w:
            return True
    return False


def match_facts(det: dict, facts: list[dict]) -> list[Match]:
    calls = [det["call"]] if isinstance(det["call"], str) else det["call"]
    out = []
    for f in facts:
        if "callee" not in f or not call_matches(calls, f):
            continue
        if not all(_kw_ok(f, k, c) for k, c in (det.get("kwargs") or {}).items()):
            continue
        if not all(_arg_ok(f, int(i), c) for i, c in (det.get("args") or {}).items()):
            continue
        if det.get("after") and not _after_ok(f, det["after"]):
            continue
        out.append(Match(f["file"], f["line"], f["callee"], f.get("snippet", "")))
    return out


# ---------- corpus of facts ----------

class FactCorpus:
    """A real-code corpus for Go or Java, parsed once and cached as facts on disk."""

    def __init__(self, roots: list[str], lang: str, limit: int | None = None):
        files = []
        for root in roots:
            if root.endswith(".zip"):
                root = _unzip(root)
            for dp, dn, fn in os.walk(root):
                dn[:] = sorted(d for d in dn if d not in ("testdata", "vendor", ".git", "test", "tests"))
                for f in sorted(fn):
                    if f.endswith(".go" if lang == "go" else ".java") and not f.endswith("_test.go"):
                        files.append(os.path.join(dp, f))
        if limit:
            files = files[:limit]
        key = hashlib.sha256(("\n".join(files) + lang + _frontend_hash(lang)).encode()).hexdigest()[:16]
        cache = CACHE / f"facts-{lang}-{key}.jsonl"
        self.files = files
        self.lang = lang
        if cache.exists():
            facts = [json.loads(l) for l in cache.read_text().splitlines()]
        else:
            facts = [f for fl in facts_for_files(files, lang).values() for f in fl]
            CACHE.mkdir(parents=True, exist_ok=True)
            cache.write_text("".join(json.dumps(f) + "\n" for f in facts))
        self.by_tail: dict[str, list[dict]] = {}
        for f in facts:
            if "callee" in f:
                self.by_tail.setdefault(f["callee"].rsplit(".", 1)[-1], []).append(f)
        self._memo: dict[str, list] = {}

    def __len__(self):
        return len(self.files)

    def hits(self, det: dict, cap: int = 10_000):
        key = json.dumps({k: det.get(k) for k in ("call", "kwargs", "args", "after")}, sort_keys=True) + f"|{cap}"
        if key in self._memo:
            return self._memo[key]
        calls = [det["call"]] if isinstance(det["call"], str) else det["call"]
        pool = []
        for c in calls:
            pool += self.by_tail.get(c.rsplit(".", 1)[-1], [])
        out = match_facts(det, pool)[:cap]
        self._memo[key] = out
        return out


def _frontend_hash(lang):
    p = ROOT / "frontends" / ("go/main.go" if lang == "go" else "java/Facts.java")
    return hashlib.sha256(p.read_bytes()).hexdigest()[:12]


def _unzip(path):
    out = CACHE / ("unzip-" + hashlib.sha256(path.encode()).hexdigest()[:10])
    if not out.exists():
        import zipfile
        with zipfile.ZipFile(path) as z:
            members = [m for m in z.namelist() if m.endswith(".java")]
            z.extractall(out, members)
    return str(out)
