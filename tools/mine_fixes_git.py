"""Mine real security fixes for Python, Go and Java from the GitHub Advisory Database, over git.

Uses a sparse clone of github/advisory-database (reviewed advisories) and, for each
advisory that links a fix commit, a shallow blob-less `git fetch` of that one commit.
No REST API, so no rate limit. For each changed non-test source file the file before
(parent) and after (fix) is saved in the bench/real case format.

    git clone --depth 1 --filter=blob:none --sparse https://github.com/github/advisory-database adb
    (cd adb && git sparse-checkout set advisories/github-reviewed)
    python tools/mine_fixes_git.py --adb adb --per-eco 400 --out bench/real
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

COMMIT_RX = re.compile(r"^https://github\.com/([\w.-]+)/([\w.-]+)/commit/([0-9a-f]{7,40})$")
EXT = {"PyPI": ".py", "Go": ".go", "Maven": ".java"}
LANG = {"PyPI": "python", "Go": "go", "Maven": "java"}
TEST_RX = re.compile(r"(^|/)(tests?|testing|testdata|src/test|__tests__)/|(^|/)test_[^/]*$|_test\.(py|go)$|Tests?\.java$|conftest\.py$")
MAX_FILE = 400_000
MAX_FILES = 6


def candidates(adb: str):
    for f in glob.glob(os.path.join(adb, "advisories/github-reviewed/*/*/*/*.json")):
        a = json.loads(Path(f).read_text())
        if a.get("withdrawn"):
            continue
        ecos = [x["package"]["ecosystem"] for x in a.get("affected", []) if x["package"]["ecosystem"] in EXT]
        if not ecos:
            continue
        commits = []
        for r in a.get("references", []):
            m = COMMIT_RX.match(r["url"].split("#")[0].split("?")[0].rstrip("/"))
            if m and m.groups() not in commits:
                commits.append(m.groups())
        if not commits:
            continue
        ds = a.get("database_specific", {})
        yield {"ghsa": a["id"], "eco": ecos[0], "cve": next((x for x in a.get("aliases", []) if x.startswith("CVE-")), None),
               "cwes": ds.get("cwe_ids") or [], "severity": ds.get("severity"), "title": a.get("summary", ""),
               "published": a.get("published", ""), "packages": sorted({x["package"]["name"] for x in a["affected"]}),
               "commits": commits[:2]}


def git(cwd, *args, timeout=120):
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, timeout=timeout,
                          env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})


def mine_one(adv: dict) -> list[dict]:
    ext = EXT[adv["eco"]]
    for owner, repo, sha in adv["commits"]:
        d = tempfile.mkdtemp(prefix="variantry-mine-")
        try:
            git(d, "init", "-q")
            r = git(d, "fetch", "-q", "--depth=2", "--filter=blob:none", f"https://github.com/{owner}/{repo}", sha)
            if r.returncode:
                continue
            r = git(d, "diff", "--name-status", "--no-renames", "FETCH_HEAD^", "FETCH_HEAD")
            if r.returncode:
                continue
            files = [ln.split("\t", 1)[1] for ln in r.stdout.decode().splitlines()
                     if ln.startswith("M\t") and ln.endswith(ext) and not TEST_RX.search(ln.split("\t", 1)[1])]
            if not files or len(files) > MAX_FILES:
                continue
            full = git(d, "rev-parse", "FETCH_HEAD").stdout.decode().strip()
            out = []
            for k, path in enumerate(files, 1):
                pre = git(d, "show", f"FETCH_HEAD^:{path}")
                post = git(d, "show", f"FETCH_HEAD:{path}")
                if pre.returncode or post.returncode or len(pre.stdout) > MAX_FILE or pre.stdout == post.stdout:
                    continue
                out.append({"id": f"{adv['ghsa']}-{k}", "ghsa": adv["ghsa"], "cve": adv["cve"],
                            "cwe": (adv["cwes"] or ["CWE-unknown"])[0], "cwes": adv["cwes"], "title": adv["title"],
                            "severity": adv["severity"], "packages": adv["packages"], "lang": LANG[adv["eco"]],
                            "published": adv["published"], "reference": f"https://github.com/{owner}/{repo}/commit/{full}",
                            "file": path, "pre": pre.stdout.decode("utf-8", "replace"),
                            "post": post.stdout.decode("utf-8", "replace"), "variants_pos": [], "variants_neg": []})
            if out:
                return out
        except subprocess.TimeoutExpired:
            continue
        finally:
            shutil.rmtree(d, ignore_errors=True)
    return []


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--adb", required=True)
    ap.add_argument("--per-eco", type=int, default=400, help="advisories to attempt per ecosystem")
    ap.add_argument("--workers", type=int, default=12)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--out", default="bench/real")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    by_eco: dict[str, list] = {}
    for c in candidates(a.adb):
        by_eco.setdefault(c["eco"], []).append(c)
    rnd = random.Random(a.seed)
    todo = []
    for eco, cs in sorted(by_eco.items()):
        cs.sort(key=lambda c: c["ghsa"])
        rnd.shuffle(cs)  # uniform sample, not cherry-picked by CWE
        todo += cs[: a.per_eco]
        print(f"{eco}: {len(cs)} advisories with a fix commit, attempting {min(a.per_eco, len(cs))}", flush=True)
    stats = {"attempted": len(todo), "advisories": 0, "files": 0}
    with ThreadPoolExecutor(a.workers) as ex:
        futs = {ex.submit(mine_one, c): c for c in todo}
        for i, f in enumerate(as_completed(futs), 1):
            recs = f.result()
            for r in recs:
                (out / f"{r['id']}.json").write_text(json.dumps(r) + "\n")
            if recs:
                stats["advisories"] += 1
                stats["files"] += len(recs)
            if i % 50 == 0:
                print(f"  {i}/{len(todo)} done, {stats['advisories']} usable", flush=True)
    (out / "_mined.json").write_text(json.dumps({**stats, "per_eco": a.per_eco, "seed": a.seed,
                                                  "pool": {k: len(v) for k, v in by_eco.items()}}, indent=2) + "\n")
    print(json.dumps(stats))


if __name__ == "__main__":
    sys.exit(main())
