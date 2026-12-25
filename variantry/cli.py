"""variantry: fix -> verified detector -> signed pack -> fleet-wide scan + VEX.

  variantry derive <case.json|pre.py post.py> [--model] [--corpus DIR..]   derive and gate detectors
  variantry release --out pack.json [--model] [--eval results.json]        derive all bench cases into a pack
  variantry pack keygen|sign|verify ...
  variantry scan <dir> --pack pack.json (--pub key --sig sig | --bundle b --identity id) [--sarif out]
  variantry fleet <fleet-dir> <advisory.json..> [--vex out] [--model]
  variantry eval ... (see variantry.evalh)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from . import evalh, fleet, pack as P
from .detector import match_parsed, parse
from .gate import Corpus
from .llm import Budget, OpenAICompatClient, Proposer
from .pipeline import derive

DEFAULT_CORPUS = evalh.DEFAULT_CORPUS


def _corpus(roots):
    roots = roots if roots is not None else [r for r in DEFAULT_CORPUS if Path(r).exists()]
    return Corpus(roots) if roots else None


def cmd_derive(a):
    if len(a.inputs) == 1:
        c = json.loads(Path(a.inputs[0]).read_text())
        cid, pre, post = c["id"], c["pre"], c["post"]
    else:
        cid, pre, post = Path(a.inputs[0]).stem, Path(a.inputs[0]).read_text(), Path(a.inputs[1]).read_text()
    prop = Proposer(OpenAICompatClient.from_env(), a.audit) if a.model else None
    d = derive(cid, pre, post, _corpus(a.corpus), prop)
    for v in d.verdicts:
        print(("PASS " if v.ok else "FAIL ") + f"[{v.detector.get('source')}] {json.dumps({k: v.detector.get(k) for k in ('call', 'kwargs', 'args') if v.detector.get(k)})}"
              + (f"  corpus={v.corpus_hits}" if v.ok else f"  ({v.reason})"))
    print(json.dumps(d.rules, indent=2))
    return 0 if d.rules else 1


KEY = ("call", "kwargs", "args", "after")


def cmd_release(a):
    roots = a.corpus if a.corpus is not None else [r for r in DEFAULT_CORPUS if Path(r).exists()]
    cmap = evalh.corpora(roots, a.go_corpus, a.java_corpus)
    prop = Proposer(OpenAICompatClient.from_env(), a.audit, Budget()) if a.model else None
    rules, prov = [], {"created": int(time.time()), "model": getattr(prop.client, "model", None) if prop else None,
                       "corpus_files": {k: len(v) if v else 0 for k, v in cmap.items()}, "rules": {}}
    for c in evalh.load("bench/cases"):
        lang = c.get("lang", "python")
        d = derive(c["id"], c["pre"], c["post"], cmap.get(lang), prop, c.get("cwe", ""), lang=lang)
        ok = {json.dumps({k: v.detector.get(k) for k in KEY}, sort_keys=True): v for v in d.verdicts if v.ok}
        for r in d.rules:
            r = dict(r, cwe=c["cwe"], title=c["title"], severity="high")
            v = ok[json.dumps({k: r.get(k) for k in KEY}, sort_keys=True)]
            prov["rules"][r["id"]] = {"case": c["id"], "reference": c["reference"], "proposed_by": r["source"],
                                     "gate": {"pre_hits": v.pre_hits, "post_hits": v.post_hits, "corpus_hits": v.corpus_hits}}
            rules.append(r)
    if a.eval:
        prov["eval"] = json.loads(Path(a.eval).read_text())["metrics"]
    pk = P.build(rules, prov)
    Path(a.out).write_text(json.dumps(pk, indent=2) + "\n")
    print(f"{len(rules)} rules from {len({p['case'] for p in prov['rules'].values()})} cases -> {a.out} ({pk['digest']})")
    return 0


def cmd_pack(a):
    if a.action == "keygen":
        P.keygen(a.key, a.pub)
        print("wrote", a.key, a.pub)
    elif a.action == "sign":
        print("wrote", P.sign_ed25519(a.pack, a.key))
    elif a.action == "verify":
        try:
            _, how = P.load_verified(a.pack, pub=a.pub, sig=a.sig, bundle=a.bundle, identity=a.identity)
        except P.PackError as e:
            print("REFUSED:", e)
            return 2
        print("verified:", how)
    return 0


def to_sarif(results, pack, how):
    rules = {r["id"]: r for r in pack["rules"]}
    used = sorted({res["rule"] for res in results})
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "variantry", "informationUri": "https://github.com/S18-01/variantry",
                                          "rules": [{"id": i, "name": i, "shortDescription": {"text": rules[i].get("title", i)},
                                                     "properties": {"cwe": rules[i].get("cwe"), "proposed_by": rules[i].get("source"),
                                                                    "provenance": pack["provenance"]["rules"].get(i)}} for i in used]}},
                      "properties": {"pack_digest": pack["digest"], "pack_verification": how},
                      "results": [{"ruleId": r["rule"], "level": "error", "message": {"text": f"{rules[r['rule']].get('title')}: {r['snippet']}"},
                                   "locations": [{"physicalLocation": {"artifactLocation": {"uri": r["file"]},
                                                                       "region": {"startLine": r["line"]}}}]} for r in results]}]}


def cmd_scan(a):
    try:
        pk, how = P.load_verified(a.pack, pub=a.pub, sig=a.sig, bundle=a.bundle, identity=a.identity,
                                  allow_unsigned=a.allow_unsigned)
    except P.PackError as e:
        print("REFUSED:", e, file=sys.stderr)
        return 2
    if how.startswith("UNVERIFIED"):
        print("WARNING: scanning with an UNVERIFIED rule pack", file=sys.stderr)
    from .facts import facts_for_files, lang_of, match_facts
    results, by_lang = [], {"python": [], "go": [], "java": []}
    for dp, dn, fn in os.walk(a.target):
        dn[:] = sorted(d for d in dn if d not in ("__pycache__", ".git", ".venv", "node_modules", "vendor"))
        for f in sorted(fn):
            lg = lang_of(f)
            if lg:
                by_lang[lg].append(os.path.join(dp, f))
    for p in by_lang["python"]:
        pm = parse(Path(p).read_text(encoding="utf-8", errors="replace"), p)
        if pm is None:
            continue
        for r in pk["rules"]:
            if r.get("lang", "python") == "python":
                for m in match_parsed(r, pm, os.path.relpath(p, a.target)):
                    results.append({"rule": r["id"], "file": m.file, "line": m.line, "snippet": m.snippet})
    for lg in ("go", "java"):
        rules = [r for r in pk["rules"] if r.get("lang") == lg]
        if not rules or not by_lang[lg]:
            continue
        for p, fs in facts_for_files(by_lang[lg], lg).items():
            for r in rules:
                for m in match_facts(r, fs):
                    results.append({"rule": r["id"], "file": os.path.relpath(p, a.target), "line": m.line, "snippet": m.snippet})
    seen, uniq = set(), []
    for r in results:  # several rules for one bug at one site -> one finding
        k = (r["file"], r["line"], r["rule"].rsplit("-", 1)[0])
        if k not in seen:
            seen.add(k)
            uniq.append(r)
    for r in uniq:
        print(f"{r['file']}:{r['line']}: {r['rule']}: {r['snippet']}")
    print(f"{len(uniq)} finding(s); pack {pk['digest'][:19]}… verified by {how}", file=sys.stderr)
    if a.sarif:
        Path(a.sarif).write_text(json.dumps(to_sarif(uniq, pk, how), indent=2) + "\n")
    return 1 if uniq and a.fail else 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="variantry")
    sp = ap.add_subparsers(dest="cmd", required=True)
    d = sp.add_parser("derive"); d.add_argument("inputs", nargs="+"); d.add_argument("--model", action="store_true")
    d.add_argument("--corpus", nargs="*"); d.add_argument("--audit", default="results/audit.jsonl")
    r = sp.add_parser("release"); r.add_argument("--out", required=True); r.add_argument("--model", action="store_true")
    r.add_argument("--corpus", nargs="*"); r.add_argument("--go-corpus", nargs="*"); r.add_argument("--java-corpus", nargs="*")
    r.add_argument("--eval"); r.add_argument("--audit", default="results/audit.jsonl")
    p = sp.add_parser("pack"); p.add_argument("action", choices=["keygen", "sign", "verify"]); p.add_argument("pack", nargs="?")
    p.add_argument("--key", default="variantry-dev.key"); p.add_argument("--pub"); p.add_argument("--sig")
    p.add_argument("--bundle"); p.add_argument("--identity")
    s = sp.add_parser("scan"); s.add_argument("target"); s.add_argument("--pack", required=True)
    s.add_argument("--pub"); s.add_argument("--sig"); s.add_argument("--bundle"); s.add_argument("--identity")
    s.add_argument("--allow-unsigned", action="store_true"); s.add_argument("--sarif"); s.add_argument("--fail", action="store_true")
    f = sp.add_parser("fleet", add_help=False)
    e = sp.add_parser("eval", add_help=False)
    for extra in ("attest", "admit", "triage", "codeql", "metamorphic", "realeval"):
        sp.add_parser(extra, add_help=False)
    args, rest = ap.parse_known_args(argv)
    if args.cmd == "fleet":
        return fleet.main(rest)
    if args.cmd == "eval":
        return evalh.main(rest)
    if args.cmd in ("attest", "admit"):
        from . import attest
        return attest.main(rest if args.cmd == "attest" else ["admit"] + rest)
    if args.cmd == "triage":
        from . import agent
        return agent.main(rest)
    if args.cmd in ("codeql", "metamorphic", "realeval"):
        import importlib
        return importlib.import_module(f"variantry.{args.cmd}").main(rest)
    if args.cmd == "pack" and args.action == "keygen":
        args.pub = args.pub or "variantry-dev.pub"
    return {"derive": cmd_derive, "release": cmd_release, "pack": cmd_pack, "scan": cmd_scan}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
