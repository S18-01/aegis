"""Benchmark on real security fixes at scale (Python, Go, Java), from tools/mine_fixes_git.py.

The cases are a uniform random sample of reviewed GitHub advisories that link a fix
commit: not curated, so most are logic bugs (path traversal checks, resource limits,
authorization) that no call-level rule can express. Results are reported by bug class
instead of hiding that:

  * api-misuse: the fix changes how a dangerous API is called (shell=True, verify=False,
    yaml.load, XML parser features, weak hashes, InsecureSkipVerify, ...). This is
    what patch-to-detector targets.
  * logic: everything else. Counted, not claimed.

Measures
  gate pass rate        advisories for which a rule hits the vulnerable file, misses
                        the fixed file and stays under the noise budget on a corpus
  temporal held-out     rules learned only from advisories published before the split
                        date, run on the vulnerable and fixed files of advisories
                        published after it, in other projects. "caught" = a rule fires
                        on the vulnerable file and not on its fix. "fires on fixed" =
                        a rule still fires after the fix (counted against).
  real-world noise      every rule is also run on all fixed files of other projects
                        (real code that a maintainer just made safe): hits per 1k files

    python -m variantry.realbench --dir bench/real --out results/realbench.json [--model]
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path

from .evalh import DEFAULT_CORPUS, DEFAULT_GO_CORPUS, ROOT
from .gate import Corpus
from .match import match, prime
from .pipeline import derive
from .relevance import tier

CASE_TIMEOUT = 60  # seconds; a case that exceeds it counts as an error, not a stall
API_MISUSE = {"CWE-78", "CWE-77", "CWE-88", "CWE-89", "CWE-94", "CWE-95", "CWE-502", "CWE-611", "CWE-776", "CWE-295",
              "CWE-297", "CWE-327", "CWE-328", "CWE-330", "CWE-338", "CWE-916", "CWE-1336", "CWE-643", "CWE-90",
              "CWE-917", "CWE-470", "CWE-1188", "CWE-757", "CWE-326", "CWE-347"}


def klass(c) -> str:
    return "api-misuse" if set(c.get("cwes") or [c["cwe"]]) & API_MISUSE else "logic"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=str(ROOT / "bench" / "real"))
    ap.add_argument("--split", type=float, default=0.7, help="share of advisories (by publish date) used for training")
    ap.add_argument("--limit", type=int)
    ap.add_argument("--lang", choices=["python", "go", "java"], help="one language per process (memory); merge with --merge")
    ap.add_argument("--merge", nargs="*", help="combine per-language result files into one")
    ap.add_argument("--model", action="store_true")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    if a.merge:
        return merge(a.merge, a.out)
    langs = (a.lang,) if a.lang else ("python", "go", "java")
    cases = []
    for f in sorted(glob.glob(a.dir + "/GHSA*.json")):
        c = json.loads(Path(f).read_text())
        if c.get("lang") in langs:
            cases.append(c)
    cases = cases[: a.limit]
    if not cases:
        print("no cases; run tools/mine_fixes_git.py")
        return 1
    if os.environ.get("VARIANTRY_STALL_DUMP"):
        import faulthandler
        faulthandler.dump_traceback_later(120, repeat=True, file=open(os.environ["VARIANTRY_STALL_DUMP"], "w"))
    t0 = time.time()
    prime([(c[k], c["lang"], k) for c in cases for k in ("pre", "post") if c["lang"] != "python"])
    t_parse = time.time() - t0
    # Noise corpora: installed third-party Python packages, the Go standard library, and, for Java
    # (no JDK sources here), the fixed files of every mined Java advisory.
    from .facts import FactCorpus
    jdir = tempfile.mkdtemp(prefix="variantry-javacorpus-")
    for i, c in enumerate(x for x in cases if x["lang"] == "java"):
        os.makedirs(f"{jdir}/{i}", exist_ok=True)
        Path(f"{jdir}/{i}/{Path(c['file']).name}").write_text(c["post"])
    corpora = {"python": Corpus([r for r in DEFAULT_CORPUS if Path(r).exists()]) if "python" in langs else None,
               "go": FactCorpus([r for r in DEFAULT_GO_CORPUS if Path(r).exists()], "go") if "go" in langs else None,
               "java": FactCorpus([jdir], "java") if "java" in langs else None}
    prop = None
    if a.model:
        from .llm import Budget, OpenAICompatClient, Proposer
        prop = Proposer(OpenAICompatClient.from_env(), str(ROOT / "results" / "audit-realbench.jsonl"), Budget(max_calls=len(cases) * 3 + 5))  # first proposal + up to 2 repair rounds per case
    rows, errors = [], []
    t1 = time.time()
    for i, c in enumerate(cases, 1):
        import signal

        def _alarm(*_):
            raise TimeoutError(f"case took over {CASE_TIMEOUT}s")
        signal.signal(signal.SIGALRM, _alarm)
        signal.alarm(CASE_TIMEOUT if not a.model else CASE_TIMEOUT * 10)
        try:
            d = derive(c["id"], c["pre"], c["post"], corpora[c["lang"]], prop, c["cwe"], lang=c["lang"])
            signal.alarm(0)
        except Exception as e:
            signal.alarm(0)  # real code finds front-end and synthesizer bugs: count them, don't stop
            errors.append({"id": c["id"], "error": f"{type(e).__name__}: {e}"[:200]})
            from .pipeline import Derivation
            d = Derivation(c["id"])
        for r in d.rules:
            r["_tier"] = tier(r, c["lang"])
        rows.append({"id": c["id"], "ghsa": c["ghsa"], "lang": c["lang"], "cwe": c["cwe"], "class": klass(c),
                     "published": c.get("published", ""), "reference": c["reference"], "file": c["file"],
                     "rules": d.rules, "reasons": Counter(v.reason for v in d.verdicts if not v.ok).most_common(2)})
        if i % 20 == 0:
            print(f"  {i}/{len(cases)} derived ({time.time() - t1:.0f}s)", flush=True)
    t_derive = time.time() - t1
    by_case = {c["id"]: c for c in cases}

    def agg(rs):
        advs = {r["ghsa"] for r in rs}
        cov = {r["ghsa"] for r in rs if r["rules"]}
        gen = {r["ghsa"] for r in rs if any(x["_tier"] == "general" for x in r["rules"])}
        return {"advisories": len(advs), "files": len(rs), "advisories_with_rule": len(cov),
                "gate_pass_rate": round(len(cov) / max(1, len(advs)), 4),
                "advisories_with_general_rule": len(gen), "general_rate": round(len(gen) / max(1, len(advs)), 4)}

    m = {"all": agg(rows), "by_lang": {}, "by_class": {}}
    for lang in ("python", "go", "java"):
        m["by_lang"][lang] = {**agg([r for r in rows if r["lang"] == lang]),
                              "by_class": {k: agg([r for r in rows if r["lang"] == lang and r["class"] == k]) for k in ("api-misuse", "logic")}}
    for k in ("api-misuse", "logic"):
        m["by_class"][k] = agg([r for r in rows if r["class"] == k])
    # temporal held-out
    advs = sorted({(r["published"], r["ghsa"]) for r in rows})
    cut = advs[int(len(advs) * a.split)][0] if advs else ""
    train = [r for r in rows if r["published"] < cut and r["rules"]]
    test = [r for r in rows if r["published"] >= cut]
    proj = lambda cid: by_case[cid]["reference"].split("/commit/")[0]
    kept, dropped = {}, 0
    for lang in ("python", "go", "java"):
        posts = [x for x in rows if x["lang"] == lang and x["published"] < cut]
        cap = max(2, int(0.01 * len(posts)))
        kept[lang] = []
        cand = [(r, rule) for r in train if r["lang"] == lang for rule in r["rules"] if rule["_tier"] == "general"]
        hits = Counter()
        for x in posts:  # file outer, rules inner: each file is parsed once
            src = by_case[x["id"]]["post"]
            for i, (r, rule) in enumerate(cand):
                if proj(x["id"]) != proj(r["id"]) and match(rule, src, lang, "post"):
                    hits[i] += 1
        for i, rr in enumerate(cand):
            if hits[i] > cap:
                dropped += 1
            else:
                kept[lang].append(rr)
    t_caught, t_fixed_fire, caught_rows = set(), set(), []
    for lang in ("python", "go", "java"):
        rules = kept[lang]
        for tr in (x for x in test if x["lang"] == lang):
            c = by_case[tr["id"]]
            for src, rule in rules:
                if by_case[src["id"]]["reference"].split("/commit/")[0] == c["reference"].split("/commit/")[0]:
                    continue  # other projects only
                on_pre, on_post = bool(match(rule, c["pre"], lang, "pre")), bool(match(rule, c["post"], lang, "post"))
                if on_pre and not on_post:
                    if tr["ghsa"] not in t_caught:
                        caught_rows.append({"caught": tr["ghsa"], "cwe": tr["cwe"], "lang": lang, "file": tr["file"],
                                            "reference": c["reference"], "rule": rule["id"], "learned_from": src["ghsa"],
                                            "learned_cwe": src["cwe"]})
                    t_caught.add(tr["ghsa"])
                elif on_post:
                    t_fixed_fire.add(tr["ghsa"])
    test_advs = {r["ghsa"] for r in test}
    test_api = {r["ghsa"] for r in test if r["class"] == "api-misuse"}
    m["temporal"] = {"split_date": cut, "train_advisories": len({r["ghsa"] for r in rows if r["published"] < cut}),
                     "train_rules": sum(len(r["rules"]) for r in train),
                     "train_general_rules": sum(1 for r in train for x in r["rules"] if x["_tier"] == "general"),
                     "dropped_by_learned_noise_filter": dropped, "deployed_rules": sum(len(v) for v in kept.values()),
                     "test_advisories": len(test_advs),
                     "test_api_misuse": len(test_api), "caught": len(t_caught),
                     "caught_api_misuse": len(t_caught & test_api),
                     "recall_api_misuse": round(len(t_caught & test_api) / max(1, len(test_api)), 4),
                     "recall_all": round(len(t_caught) / max(1, len(test_advs)), 4),
                     "fires_on_fixed_code": len(t_fixed_fire - t_caught)}
    # real-world noise: deployed rules on the fixed files of test-period advisories in other projects
    fixed_hits = Counter()
    nfixed = Counter()
    test_ids = {r["id"] for r in test}
    for lang in ("python", "go", "java"):
        rules = kept[lang]
        posts = [x for x in cases if x["lang"] == lang and x["id"] in test_ids]
        nfixed[lang] = len(posts)
        for c in posts:
            proj = c["reference"].split("/commit/")[0]
            if any(match(rule, c["post"], lang, "post") for src, rule in rules if by_case[src["id"]]["reference"].split("/commit/")[0] != proj):
                fixed_hits[lang] += 1
    m["real_world_noise"] = {lang: {"fixed_files": nfixed[lang], "files_with_a_hit": fixed_hits[lang],
                                    "per_1k_files": round(1000 * fixed_hits[lang] / max(1, nfixed[lang]), 1)} for lang in nfixed}
    mined = Path(a.dir, "_mined.json")
    m["sample"] = json.loads(mined.read_text()) if mined.exists() else None
    m["timing_s"] = {"parse": round(t_parse, 1), "derive": round(t_derive, 1)}
    m["errors"] = len(errors)
    m["rules"] = sum(len(r["rules"]) for r in rows)
    m["rules_by_tier"] = dict(Counter(x["_tier"] for r in rows for x in r["rules"]))
    m["model"] = getattr(prop.client, "model", None) if prop else None
    print(json.dumps(m, indent=2))
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        slim = [{k: v for k, v in r.items() if k != "reasons"} | {"rules": [{"id": x["id"], "tier": x["_tier"], "call": x["call"]} for x in r["rules"]]} for r in rows]
        Path(a.out).write_text(json.dumps({"metrics": m, "caught": caught_rows, "rows": slim, "errors": errors}, indent=2) + "\n")
    return 0


def merge(paths, out):
    parts = [json.loads(Path(p).read_text()) for p in paths]
    rows = [r for p in parts for r in p["rows"]]
    caught = [c for p in parts for c in p["caught"]]
    calls = {x["id"]: x["call"] for r in rows for x in r["rules"]}
    for c in caught:
        c["call"] = calls.get(c["rule"])
    ms = [p["metrics"] for p in parts]

    def agg(rs):
        advs = {r["ghsa"] for r in rs}
        cov = {r["ghsa"] for r in rs if r["rules"]}
        gen = {r["ghsa"] for r in rs if any(x["tier"] == "general" for x in r["rules"])}
        return {"advisories": len(advs), "files": len(rs), "advisories_with_rule": len(cov),
                "gate_pass_rate": round(len(cov) / max(1, len(advs)), 4),
                "advisories_with_general_rule": len(gen), "general_rate": round(len(gen) / max(1, len(advs)), 4)}
    m = {"all": agg(rows), "by_lang": {}, "by_class": {k: agg([r for r in rows if r["class"] == k]) for k in ("api-misuse", "logic")}}
    for x in ms:
        m["by_lang"].update({k: v for k, v in x["by_lang"].items() if v["advisories"]})
    T = [x["temporal"] for x in ms]
    sm = lambda k: sum(t[k] for t in T)
    m["temporal"] = {"split": "70% of each language's advisories by publish date",
                     "split_date": {x_l: t["split_date"] for x_l, t in zip([next(k for k, v in x["by_lang"].items() if v["advisories"]) for x in ms], T)},
                     **{k: sm(k) for k in ("train_advisories", "train_rules", "train_general_rules", "dropped_by_learned_noise_filter",
                                           "deployed_rules", "test_advisories", "test_api_misuse", "caught", "caught_api_misuse", "fires_on_fixed_code")}}
    m["temporal"]["recall_api_misuse"] = round(m["temporal"]["caught_api_misuse"] / max(1, m["temporal"]["test_api_misuse"]), 4)
    m["temporal"]["recall_all"] = round(m["temporal"]["caught"] / max(1, m["temporal"]["test_advisories"]), 4)
    m["real_world_noise"] = {k: v for x in ms for k, v in x["real_world_noise"].items() if v["fixed_files"]}
    m["sample"] = ms[0].get("sample")
    m["timing_s"] = {k: round(sum(x["timing_s"][k] for x in ms), 1) for k in ("parse", "derive")}
    m["rules"] = sum(x["rules"] for x in ms)
    m["errors"] = sum(x.get("errors", 0) for x in ms)
    m["rules_by_tier"] = dict(Counter(x["tier"] for r in rows for x in r["rules"]))
    m["model"] = ms[0].get("model")
    print(json.dumps(m, indent=2))
    if out:
        Path(out).write_text(json.dumps({"metrics": m, "caught": caught, "rows": rows}, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
