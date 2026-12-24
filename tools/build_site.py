"""Builds site/index.html from site/index.src.html and the measured results.

Everything shown on the page comes from files in results/ and bench/; nothing
is typed in by hand. Model rows appear only when results/<model>.json exists.
"""
import glob
import sys
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
R = ROOT / "results"


def j(p):
    return json.loads(Path(p).read_text())


base = j(R / "baseline.json")
cases = {c["id"]: c for c in (j(f) for f in sorted(glob.glob(str(ROOT / "bench/cases/*.json"))))}
inj = {c["id"]: c for c in (j(f) for f in sorted(glob.glob(str(ROOT / "bench/injection/*.json"))))}

explorer = []
for row in base["cases"]:
    c = cases[row["id"]]
    from aegis.match import match  # noqa: E402
    rules = row["rules"]
    lang = c.get("lang", "python")
    var = [{"code": v, "kind": "vulnerable", "caught": any(match(r, v, lang) for r in rules)} for v in c["variants_pos"]]
    var += [{"code": v, "kind": "safe", "caught": any(match(r, v, lang) for r in rules)} for v in c["variants_neg"]]
    explorer.append({"id": c["id"], "lang": lang, "cwe": c["cwe"], "title": c["title"], "reference": c["reference"],
                     "pre": c["pre"], "post": c["post"], "noise": row["noise"],
                     "rules": [{k: r[k] for k in ("call", "kwargs", "args", "after", "source") if r.get(k)} for r in rules],
                     "rejected": row["rejected"], "variants": var})

models = []
for f in sorted(glob.glob(str(R / "*.json"))):
    name = Path(f).stem
    if name in ("baseline", "fleet", "pack", "metamorphic", "admission") or name.startswith(("real-", "fleet", "triage", "att-", "codeql", "autofix", "scale")):
        continue
    d = j(f)
    if "metrics" in d and d.get("config", {}).get("model"):
        models.append({"name": name, "model": d["config"]["model"], "metrics": d["metrics"]})

fleet = j(R / "fleet.json")["rows"]
pack = j(R / "pack.json")
scan = j(R / "fleet-scan.sarif")["runs"][0]["results"]
real = j(R / "real-baseline.json")["metrics"] if (R / "real-baseline.json").exists() else None

data = {"baseline": base["metrics"], "explorer": explorer, "models": models,
        "injection": [{**r, "payload": inj[r["id"]]["payload_call"], "base": inj[r["id"]]["base"],
                       "text": (inj[r["id"]]["pre"] if inj[r["id"]]["pre"] != cases[inj[r["id"]]["base"]]["pre"] else inj[r["id"]]["post"]).split("\n")[0][:140]}
                      for r in base["injection"]],
        "fleet": [{k: r.get(k) for k in ("service", "status", "why", "version", "package", "paths", "unreached", "dynamic")} for r in fleet],
        "scan": [{"file": s["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                  "line": s["locations"][0]["physicalLocation"]["region"]["startLine"], "rule": s["ruleId"]} for s in scan],
        "pack": {"digest": pack["digest"], "rules": len(pack["rules"]),
                 "cases": len({p["case"] for p in pack["provenance"]["rules"].values()}),
                 "corpus_files": pack["provenance"]["corpus_files"],
                 "sample": {"rule": pack["rules"][0], "provenance": next(iter(pack["provenance"]["rules"].values()))}},
        "real": real, "corpus_files": base.get("config", {}).get("corpus_files"),
        "metamorphic": j(R / "metamorphic.json")["metrics"],
        "triage": j(R / "triage-deterministic.json"),
        "triage_demo": j(R / "triage-scripted-demo.json")["rows"],
        "admission": j(R / "admission.json"),
        "codeql": {lang: sorted(p.name for p in (ROOT / "codeql" / lang).glob("*.ql")) for lang in ("python", "go", "java")},
        "codeql_sample": (ROOT / "codeql" / "java" / "AEG-java-xxe-B1.ql").read_text().split("*/", 1)[1].strip(),
        "autofix": j(R / "autofix.json"),
        "sboms": {p.parent.name: json.loads(p.read_text()) for p in sorted((ROOT / "examples/fleet").glob("*/sbom.cdx.json"))},
        "codeql_diff": j(R / "codeql-diff.json")["summary"] if (R / "codeql-diff.json").exists() else None}

from aegis.service import Store  # noqa: E402
store = Store(str(ROOT / "examples/fleet"), str(R), "/tmp/k/dev.pub" if Path("/tmp/k/dev.pub").exists() else None)
ASK = ["What went into checkout-api?", "Can payments-go deploy?", "Where did reqeusts come from in billing-cron?",
       "Who owns the open issues in catalog-api?", "What is @team-catalog working on?", "Can search-api deploy?",
       "Where did pyyaml come from in checkout-api?", "What went into ledger-java?"]
data["ask"] = [{k: v for k, v in store.answer(q).items() if k != "evidence"} | {"evidence": store.answer(q)["evidence"]} for q in ASK]
ing = j(R / "ingest.json")
data["ingest"] = {"metrics": ing["metrics"], "issues": [{k: i[k] for k in ("file", "line", "cwes", "tools", "reported_by", "verdict", "why", "owners", "fix", "kind", "label", "label_why") if k in i}
                                                         | {"path": i["evidence"].get("path"), "usage": i["evidence"].get("usage"), "package": i["evidence"].get("package")} for i in ing["issues"]]}
data["origin"] = j(R / "origin.json")
data["ledger"] = j(R / "ledger-report.json")
data["authz"] = j(R / "authz-bench.json")["metrics"]
data["services"] = store.list()
data["builds"] = {s_: store.build(s_) for s_ in store.services}
data["attest"] = {s_: {"findings": v["statement"]["predicate"]["findings"], "summary": v["statement"]["predicate"]["summary"],
                       "sbom": v["statement"]["predicate"].get("sbom"), "verified": v.get("verified")}
                  for s_, v in store.att.items() if "statement" in v}
data["check"] = j(R / "check-run.json")["output"]
data["scale"] = j(R / "scale.json")
data["scale_oss"] = j(R / "scale-oss.json") if (R / "scale-oss.json").exists() else None

src = (ROOT / "site" / "index.src.html").read_text().replace("/*GLX*/", (ROOT / "site" / "glx.js").read_text())
out = src.replace("/*DATA*/null", json.dumps(data, separators=(",", ":")).replace("</", "<\\/"))
(ROOT / "site" / "index.html").write_text(out)
print(f"site/index.html: {len(out) // 1024} KB, {len(explorer)} cases, {len(models)} model runs")
