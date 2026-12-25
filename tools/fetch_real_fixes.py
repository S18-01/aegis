"""Mine real Python security fixes from the GitHub Advisory Database.

For reviewed pip advisories that link a fix commit on GitHub, fetch the commit,
and for each changed non-test .py file save the file before (parent) and after
(fix). Output: bench/real/<GHSA>-<n>.json with the same shape as the curated
cases, minus held-out variants (generalisation on real data is measured across
advisories of the same CWE instead; see variantry.realeval).

Runs in CI with GITHUB_TOKEN (REST rate limit 1000+/h). Not run in tests.

    GITHUB_TOKEN=... python tools/fetch_real_fixes.py --max 150 --out bench/real
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

API = "https://api.github.com"
COMMIT_RX = re.compile(r"^https://github\.com/([\w.-]+)/([\w.-]+)/commit/([0-9a-f]{7,40})")
MAX_FILE = 400_000


def get(url, token, raw=False):
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "variantry-bench",
                                               **({"Authorization": f"Bearer {token}"} if token else {})})
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                body = r.read()
                return body.decode("utf-8", "replace") if raw else json.loads(body), dict(r.headers)
        except urllib.error.HTTPError as e:
            if e.code in (403, 429) and attempt < 3:
                time.sleep(int(e.headers.get("Retry-After", "20")))
                continue
            if e.code == 404:
                return None, {}
            raise
        except (urllib.error.URLError, TimeoutError):
            if attempt == 3:
                raise
            time.sleep(5)


def advisories(token, limit):
    url = f"{API}/advisories?ecosystem=pip&type=reviewed&per_page=100&sort=published&direction=desc"
    n = 0
    while url and n < limit * 6:
        page, headers = get(url, token)
        for a in page or []:
            n += 1
            yield a
        m = re.search(r'<([^>]+)>;\s*rel="next"', headers.get("Link", ""))
        url = m.group(1) if m else None


def raw(owner, repo, ref, path, token):
    url = f"https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{urllib.parse.quote(path)}"
    text, _ = get(url, token, raw=True)
    return text


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--max", type=int, default=150, help="advisories with a usable fix to collect")
    ap.add_argument("--out", default="bench/real")
    a = ap.parse_args()
    token = os.environ.get("GITHUB_TOKEN", "")
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    got = skipped = 0
    for adv in advisories(token, a.max):
        if got >= a.max:
            break
        commits = [COMMIT_RX.match(r) for r in adv.get("references") or []]
        commits = [m for m in commits if m]
        if not commits:
            skipped += 1
            continue
        owner, repo, sha = commits[0].groups()
        c, _ = get(f"{API}/repos/{owner}/{repo}/commits/{sha}", token)
        if not c or not c.get("parents"):
            skipped += 1
            continue
        parent = c["parents"][0]["sha"]
        files = [f for f in c.get("files", []) if f["filename"].endswith(".py") and f["status"] == "modified"
                 and not re.search(r"(^|/)(tests?|testing)/|(^|/)test_|_test\.py$|conftest\.py$", f["filename"])]
        if not files or len(files) > 6:
            skipped += 1
            continue
        k = 0
        for f in files:
            pre, post = raw(owner, repo, parent, f["filename"], token), raw(owner, repo, c["sha"], f["filename"], token)
            if not pre or not post or len(pre) > MAX_FILE or pre == post:
                continue
            k += 1
            rec = {"id": f"{adv['ghsa_id']}-{k}", "ghsa": adv["ghsa_id"], "cve": adv.get("cve_id"),
                   "cwe": (adv.get("cwes") or [{}])[0].get("cwe_id", "CWE-unknown"),
                   "cwes": [w.get("cwe_id") for w in adv.get("cwes") or []],
                   "title": adv.get("summary", ""), "severity": adv.get("severity"),
                   "packages": [v["package"]["name"] for v in adv.get("vulnerabilities") or []],
                   "reference": f"https://github.com/{owner}/{repo}/commit/{c['sha']}",
                   "file": f["filename"], "pre": pre, "post": post, "variants_pos": [], "variants_neg": []}
            (out / f"{rec['id']}.json").write_text(json.dumps(rec) + "\n")
        if k:
            got += 1
            print(f"{adv['ghsa_id']} {owner}/{repo}@{c['sha'][:10]} files={k} {rec['cwe']}", flush=True)
    print(f"collected {got} advisories ({skipped} skipped: no GitHub fix commit, no .py change, or too large)")
    return 0 if got else 1


if __name__ == "__main__":
    sys.exit(main())
