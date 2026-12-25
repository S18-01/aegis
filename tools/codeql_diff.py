"""Differential check: Variantry matcher vs. the compiled CodeQL queries, on the
same benchmark files. Reports per-rule agreement and every disagreement.

    python tools/codeql_diff.py --pack results/pack.json --src build/bench-src \\
        --sarif build/codeql-python.sarif build/codeql-go.sarif build/codeql-java.sarif \\
        --compiled build/codeql-compiled.json --out results/codeql-diff.json
"""
import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from variantry.match import match  # noqa: E402


def norm(uri: str) -> str:
    return re.sub(r"^(file://)?.*?bench-src/", "", uri)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pack", required=True)
    ap.add_argument("--src", required=True)
    ap.add_argument("--sarif", nargs="+", required=True)
    ap.add_argument("--compiled", help="JSON {rule_id: true|error text} from the compile step")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    rules = {r["id"]: r for r in json.loads(Path(a.pack).read_text())["rules"]}
    manifest = json.loads((Path(a.src) / "manifest.json").read_text())
    compiled = json.loads(Path(a.compiled).read_text()) if a.compiled else {}
    cq: dict[tuple, set] = {}
    for s in a.sarif:
        if not Path(s).exists():
            continue
        for run in json.loads(Path(s).read_text()).get("runs", []):
            for res in run.get("results", []):
                rid = res.get("ruleId", "").split("/")[-1]
                loc = res["locations"][0]["physicalLocation"]
                cq.setdefault((rid, norm(loc["artifactLocation"]["uri"])), set()).add(loc["region"]["startLine"])
    by_id = {re.sub(r"[^a-z0-9-]", "-", k.lower()): k for k in rules}
    cq = {(by_id.get(r, r), f): v for (r, f), v in cq.items()}
    rows, agree, total = [], 0, 0
    for rid, r in rules.items():
        lang = r.get("lang", "python")
        if compiled and compiled.get(rid) is not True:
            rows.append({"rule": rid, "lang": lang, "status": "not compiled", "error": str(compiled.get(rid))[:300]})
            continue
        dis = []
        for m in manifest:
            if m["lang"] != lang:
                continue
            a_hit = bool(match(r, m["source"], lang, m["path"]))
            c_hit = bool(cq.get((rid, m["path"])))
            total += 1
            agree += a_hit == c_hit
            if a_hit != c_hit:
                dis.append({"file": m["path"], "variantry": a_hit, "codeql": c_hit})
        rows.append({"rule": rid, "lang": lang, "status": "compared", "disagreements": dis})
    summary = {"rules": len(rules), "compiled": sum(1 for r in rows if r["status"] == "compared"),
               "file_rule_pairs": total, "agreement": round(agree / max(1, total), 4)}
    for lang in ("python", "go", "java"):
        rs = [r for r in rows if r["lang"] == lang]
        summary[lang] = {"rules": len(rs), "compiled": sum(1 for r in rs if r["status"] == "compared"),
                         "rules_with_disagreement": sum(1 for r in rs if r.get("disagreements"))}
    Path(a.out).write_text(json.dumps({"summary": summary, "rows": rows}, indent=2) + "\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
