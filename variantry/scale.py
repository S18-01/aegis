"""Fleet-scale scanning: many repositories, parallel workers, content-addressed cache.

    python -m variantry.scale --pack results/pack.json --roots /path/to/repos ... --out results/scale.json

Built for an organisation with thousands of repositories, where the same files
are scanned again and again:
  * a repository is any top-level directory under a root
  * every file is keyed by sha256(content) + pack digest: an unchanged file is
    never parsed twice, across repositories, branches or runs (vendored copies
    of the same library dedupe for free)
  * Python files fan out over a process pool; Go/Java go through their front
    ends in batches
  * findings get cheap, scalable evidence: whether outside data reaches the
    flagged call. Data-flow rules with no tainted argument are closed with that
    evidence. Configuration rules stay open.
Reports cold time, warm (fully cached) time, and incremental time after 1% of
files change, plus findings, dedupe and auto-closure across the whole fleet.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import sys
import time
import warnings
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

CACHE = Path(os.environ.get("VARIANTRY_CACHE", Path.home() / ".cache" / "variantry")) / "scan"
EXT = {".py": "python", ".go": "go", ".java": "java"}
SKIP = {"__pycache__", ".git", "node_modules", "testdata", "vendor", "tests", "test"}
DATA_OPS = {"tainted", "formatted", "non_constant"}

_RULES: list = []


def _init(rules):
    global _RULES
    _RULES = rules
    warnings.simplefilter("ignore")


def _scan_py(path: str):
    from .detector import parse, match_parsed
    try:
        src = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return path, None, 0
    pm = parse(src, path)
    if pm is None:
        return path, [], src.count("\n") + 1
    out = []
    by_line = {}
    for n in pm.calls:
        by_line.setdefault(n.lineno, []).append(n)
    for r in _RULES:
        for m in match_parsed(r, pm, path):
            tainted = False
            for n in by_line.get(m.line, []):
                tn = pm.tainted.get(id(n), set())
                import ast
                if any(isinstance(x, ast.Name) and x.id in tn for a in n.args for x in ast.walk(a)):
                    tainted = True
            out.append({"rule": r["id"], "line": m.line, "tainted": tainted, "snippet": m.snippet[:120]})
    return path, out, src.count("\n") + 1


def _repos(roots: list[str]) -> dict[str, list[str]]:
    repos: dict[str, list[str]] = defaultdict(list)
    seen: set[str] = set()
    real_roots = {os.path.realpath(r) for r in roots}
    for root in roots:
        root = os.path.realpath(root)
        for top in sorted(os.listdir(root)):
            p = os.path.join(root, top)
            if not os.path.isdir(p) or top in SKIP or top.endswith((".dist-info", ".egg-info")) or top.startswith("."):
                continue
            if os.path.realpath(p) in real_roots or top in ("site-packages", "dist-packages"):
                continue  # another root (or a packages dir) nested inside this one
            for dp, dn, fn in os.walk(p):
                dn[:] = sorted(d for d in dn if d not in SKIP)
                for f in fn:
                    if os.path.splitext(f)[1] in EXT and not f.endswith("_test.go"):
                        rp = os.path.realpath(os.path.join(dp, f))
                        if rp not in seen:
                            seen.add(rp)
                            repos[f"{os.path.basename(root)}/{top}"].append(rp)
    return {k: v for k, v in repos.items() if v}


def _key(path: str, pack_digest: str) -> str | None:
    try:
        h = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return None
    return hashlib.sha256((h + pack_digest).encode()).hexdigest()


def scan(roots: list[str], pack: dict, workers: int | None = None, use_cache: bool = True) -> dict:
    t0 = time.time()
    repos = _repos(roots)
    files = [(r, f) for r, fs in repos.items() for f in fs]
    digest = pack["digest"]
    CACHE.mkdir(parents=True, exist_ok=True)
    keyed, todo, results, cached = {}, {"python": [], "go": [], "java": []}, {}, 0
    for r, f in files:
        k = _key(f, digest)
        keyed[f] = k
        cp = CACHE / f"{k}.json" if k else None
        if use_cache and cp and cp.exists():
            results[f] = json.loads(cp.read_text())
            cached += 1
        else:
            todo[EXT[os.path.splitext(f)[1]]].append(f)
    t_disc = time.time() - t0
    py_rules = [r for r in pack["rules"] if r.get("lang", "python") == "python"]
    if todo["python"]:
        with ProcessPoolExecutor(max_workers=workers or os.cpu_count(), initializer=_init, initargs=(py_rules,)) as ex:
            for path, out, loc in ex.map(_scan_py, todo["python"], chunksize=64):
                if out is None:
                    continue
                results[path] = {"findings": out, "loc": loc}
                if keyed.get(path):
                    (CACHE / f"{keyed[path]}.json").write_text(json.dumps(results[path]))
    for lang in ("go", "java"):
        rules = [r for r in pack["rules"] if r.get("lang") == lang]
        if not todo[lang] or not rules:
            for f in todo[lang]:
                results[f] = {"findings": [], "loc": 0}
            continue
        from .facts import facts_for_files, match_facts
        for path, fs in facts_for_files(todo[lang], lang).items():
            out = []
            calls = [x for x in fs if "callee" in x]
            for r in rules:
                for m in match_facts(r, calls):
                    tf = next((c for c in calls if c["line"] == m.line), {})
                    out.append({"rule": r["id"], "line": m.line, "tainted": any(a.get("tainted") for a in tf.get("args", [])),
                                "snippet": m.snippet[:120]})
            try:
                loc = Path(path).read_text(errors="replace").count("\n") + 1
            except OSError:
                loc = 0
            results[path] = {"findings": out, "loc": loc}
            if keyed.get(path):
                (CACHE / f"{keyed[path]}.json").write_text(json.dumps(results[path]))
    elapsed = time.time() - t0
    return {"repos": repos, "results": results, "elapsed": elapsed, "discover_s": t_disc, "cached": cached, "scanned": len(files) - cached}


def summarize(run: dict, pack: dict) -> dict:
    rules = {r["id"]: r for r in pack["rules"]}
    loc = sum(v.get("loc", 0) for v in run["results"].values())
    langs = Counter(EXT[os.path.splitext(f)[1]] for f in run["results"])
    per_rule, per_repo = Counter(), Counter()
    sites, closed, open_ = set(), 0, 0
    file_repo = {f: r for r, fs in run["repos"].items() for f in fs}
    for f, v in run["results"].items():
        for x in v.get("findings", []):
            per_rule[x["rule"]] += 1
            site = (f, x["line"], x["rule"].rsplit("-", 1)[0])  # several rules from one fix at one site = one issue
            if site in sites:
                continue
            sites.add(site)
            per_repo[file_repo.get(f, "?")] += 1
            r = rules.get(x["rule"], {})
            data_rule = any(next(iter(c)) in DATA_OPS for c in (r.get("args") or {}).values())
            if data_rule and not x["tainted"]:
                closed += 1
            else:
                open_ += 1
    raw = sum(per_rule.values())
    return {"repos": len(run["repos"]), "files": len(run["results"]), "lines": loc, "languages": dict(langs),
            "rules": len(pack["rules"]), "raw_matches": raw, "issues": len(sites), "deduped": raw - len(sites),
            "closed_with_evidence": closed, "open": open_,
            "repos_with_issues": sum(1 for v in per_repo.values() if v),
            "top_rules": per_rule.most_common(8), "top_repos": per_repo.most_common(8)}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--pack", required=True)
    ap.add_argument("--roots", nargs="+", required=True)
    ap.add_argument("--workers", type=int)
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    pack = json.loads(Path(a.pack).read_text())
    import shutil
    shutil.rmtree(CACHE, ignore_errors=True)
    cold = scan(a.roots, pack, a.workers)
    s = summarize(cold, pack)
    warm = scan(a.roots, pack, a.workers)
    # incremental: 1% of files change (their cache entries invalidated), the rest is reused
    files = sorted(cold["results"])
    random.Random(7).shuffle(files)
    changed = files[: max(1, len(files) // 100)]
    for f in changed:
        k = _key(f, pack["digest"])
        if k:
            (CACHE / f"{k}.json").unlink(missing_ok=True)
    inc = scan(a.roots, pack, a.workers)
    s.update({"workers": a.workers or os.cpu_count(),
              "cold_seconds": round(cold["elapsed"], 1), "files_per_second": round(s["files"] / cold["elapsed"], 1),
              "lines_per_second": round(s["lines"] / cold["elapsed"]),
              "warm_seconds": round(warm["elapsed"], 2), "warm_cached": warm["cached"],
              "incremental_changed_files": len(changed), "incremental_seconds": round(inc["elapsed"], 2)})
    print(json.dumps(s, indent=2))
    if a.out:
        Path(a.out).write_text(json.dumps(s, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
