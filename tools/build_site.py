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
    from variantry.match import match  # noqa: E402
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
    if name in ("baseline", "fleet", "pack", "metamorphic", "admission") or name.startswith(("real-", "fleet", "triage", "att-", "codeql", "autofix", "scale", "prov", "exposure", "realbench", "symbols", "rb-", "ai-run", "ai-results")):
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
        "codeql_sample": (ROOT / "codeql" / "java" / "VRY-java-xxe-B1.ql").read_text().split("*/", 1)[1].strip(),
        "autofix": j(R / "autofix.json"),
        "sboms": {p.parent.name: json.loads(p.read_text()) for p in sorted((ROOT / "examples/fleet").glob("*/sbom.cdx.json"))},
        "codeql_diff": j(R / "codeql-diff.json")["summary"] if (R / "codeql-diff.json").exists() else None}

from variantry.service import Store  # noqa: E402
store = Store(str(ROOT / "examples/fleet"), str(R), "/tmp/k/dev.pub" if Path("/tmp/k/dev.pub").exists() else None)
ASK = ["Which services ship pyyaml below 5.4?", "Who is exposed to jinja2 older than 3.1.3 across the fleet?",
       "What went into payments-go?", "What went into checkout-api?", "Can payments-go deploy?", "Where did reqeusts come from in billing-cron?",
       "Who owns the open issues in catalog-api?", "What is @team-catalog working on?", "Can search-api deploy?",
       "Where did pyyaml come from in checkout-api?"]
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
sym = j(R / "symbols.json") if (R / "symbols.json").exists() else None
ex_rows = j(R / "exposure-sweep.json")["rows"] if (R / "exposure-sweep.json").exists() else []
why = next((r for r in ex_rows if r.get("candidate_path")), None)
mfile = next((f for f in sorted(glob.glob(str(R / "symbols-*.json"))) if "baseline" not in f), None)
msym = j(mfile) if mfile else None
tri_m = next((j(f) for f in sorted(glob.glob(str(R / "triage-*.json"))) if "deterministic" not in f and "scripted" not in f), None)
tri_d = j(R / "triage-deterministic.json")["metrics"]
data["ai"] = {"base_recall": base["metrics"]["variant_recall"], "model_recall": (models[0]["metrics"].get("variant_recall") if models else None),
              "injection": f"{base['metrics'].get('injection_impact', 0)}/{base['metrics'].get('injection_cases', 0)} rules changed by injected text",
              "sym": sym["summary"] if sym else {"derived": 0, "advisories": 0},
              "sym_model": ({"kept": sum(len(v.get("model", {}).get("kept", [])) for v in msym["advisories"].values()),
                             "dropped": sum(len(v.get("model", {}).get("dropped", [])) for v in msym["advisories"].values())} if msym else None),
              "triage_det": f"{round(tri_d['deterministic_accuracy'] * tri_d['cases'])}/{tri_d['cases']} correct",
              "triage_model": (f"{round(tri_m['metrics']['accepted_accuracy'] * tri_m['metrics']['cases'])}/{tri_m['metrics']['cases']} correct, "
                               f"{tri_m['metrics']['model_verdicts_rejected']} verdicts rejected" if tri_m else None),
              "model_name": (models[0]["model"] if models else None),
              "why": ({"advisory": why["advisory"], "package": why["package"].split("/", 1)[1], "summary": why["summary"],
                       "changed": len(why["derivation"]["changed"]), "symbols": why["derivation"]["symbols"],
                       "path": why["candidate_path"]} if why else None)}
data["ai_results"] = j(R / "ai-results.json") if (R / "ai-results.json").exists() else None
data["prov"] = {p.stem[6:]: j(p) for p in sorted(R.glob("provv-*.json")) if not p.stem.startswith("provv-shared")}
data["prov_shared"] = j(R / "provv-shared-runner-checkout-api.json") if (R / "provv-shared-runner-checkout-api.json").exists() else None
ex = j(R / "exposure-sweep.json") if (R / "exposure-sweep.json").exists() else None
data["exposure"] = {"summary": ex["summary"], "rows": [{k: r[k] for k in ("service", "advisory", "aliases", "summary", "severity", "package", "declared", "built",
                    "in_build", "build_evidence", "owners", "deploy", "fix_version", "verdict", "why")} for r in ex["rows"] if r["verdict"] != "not-affected"]} if ex else None
rb = j(R / "realbench.json") if (R / "realbench.json").exists() else None
data["realbench"] = {"metrics": rb["metrics"], "caught": rb["caught"][:12],
                     "general_examples": [{"ghsa": r["ghsa"], "lang": r["lang"], "cwe": r["cwe"], "reference": r["reference"], "file": r["file"],
                                           "rules": [x for x in r["rules"] if x["tier"] == "general"][:2]}
                                          for r in rb["rows"] if any(x["tier"] == "general" for x in r["rules"])][:40]} if rb else None
data["scale_oss"] = j(R / "scale-oss.json") if (R / "scale-oss.json").exists() else None

src = (ROOT / "site" / "index.src.html").read_text().replace("/*GLX*/", (ROOT / "site" / "glx.js").read_text())
out = src.replace("/*DATA*/null", json.dumps(data, separators=(",", ":")).replace("</", "<\\/"))
(ROOT / "site" / "index.html").write_text(out)
print(f"site/index.html: {len(out) // 1024} KB, {len(explorer)} cases, {len(models)} model runs")
