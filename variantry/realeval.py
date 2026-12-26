"""Score the pipeline on real fix commits (bench/real, from tools/fetch_real_fixes.py).

Real fixes don't come with held-out variants, so two measures:
  * gate pass rate: share of fixes for which the pipeline produced at least one
    detector that hits the vulnerable file, misses the fixed file and stays quiet
    on the corpus
  * cross-fix recall: a rule derived from one advisory, run over the pre-fix files
    of the OTHER advisories with the same CWE. Hitting them means the rule found
    a different project's instance of the same bug class. Firing on their
    post-fix files counts against it.

    python -m variantry.realeval --out results/real-baseline.json [--model]
"""
from __future__ import annotations

import argparse
import glob
import json
import sys
from collections import defaultdict
from pathlib import Path

from .detector import match_source
from .evalh import DEFAULT_CORPUS, ROOT
from .gate import Corpus
from .llm import Budget, OpenAICompatClient, Proposer
from .pipeline import derive


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=str(ROOT / "bench" / "real"))
    ap.add_argument("--model", action="store_true")
    ap.add_argument("--corpus", nargs="*")
    ap.add_argument("--out")
    ap.add_argument("--audit", default=str(ROOT / "results" / "audit-real.jsonl"))
    a = ap.parse_args(argv)
    cases = [json.loads(Path(f).read_text()) for f in sorted(glob.glob(a.dir + "/*.json"))]
    if not cases:
        print("no real cases; run tools/fetch_real_fixes.py first")
        return 1
    roots = a.corpus if a.corpus is not None else [r for r in DEFAULT_CORPUS if Path(r).exists()]
    corpus = Corpus(roots) if roots else None
    # budget: first proposal + up to 2 repair rounds per case
    prop = Proposer(OpenAICompatClient.from_env(), a.audit, Budget(max_calls=len(cases) * 3 + 5)) if a.model else None
    rows, by_cwe = [], defaultdict(list)
    for c in cases:
        d = derive(c["id"], c["pre"], c["post"], corpus, prop, c["cwe"])
        rows.append({"id": c["id"], "ghsa": c["ghsa"], "cwe": c["cwe"], "reference": c["reference"],
                     "file": c["file"], "rules": d.rules, "noise": d.noise,
                     "model_kept": sum(1 for r in d.rules if r["source"] != "baseline")})
        by_cwe[c["cwe"]].append((c, d.rules))
    cross_hits = cross_total = cross_fp = 0
    for cwe, items in by_cwe.items():
        if cwe == "CWE-unknown" or len({c["ghsa"] for c, _ in items}) < 2:
            continue
        for c, rules in items:
            if not rules:
                continue
            for o, _ in items:
                if o["ghsa"] == c["ghsa"]:
                    continue
                cross_total += 1
                if any(match_source(r, o["pre"]) for r in rules):
                    cross_hits += 1
                    if any(match_source(r, o["post"]) for r in rules):
                        cross_fp += 1
    advs = {r["ghsa"] for r in rows}
    covered = {r["ghsa"] for r in rows if r["rules"]}
    m = {"advisories": len(advs), "files": len(rows), "advisories_with_rule": len(covered),
         "gate_pass_rate": round(len(covered) / max(1, len(advs)), 4),
         "rules": sum(len(r["rules"]) for r in rows), "model_rules": sum(r["model_kept"] for r in rows),
         "cross_fix_pairs": cross_total, "cross_fix_hits": cross_hits, "cross_fix_hits_still_firing_after_fix": cross_fp,
         "model": getattr(prop.client, "model", None) if prop else None, "corpus_files": len(corpus) if corpus else 0}
    print(json.dumps(m, indent=2))
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(json.dumps({"metrics": m, "rows": rows}, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
