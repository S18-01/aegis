"""Builds site/index.html from site/index.src.html and the measured results.

Everything shown on the page comes from files in results/ and bench/; nothing
is typed in by hand. Model rows appear only when results/<model>.json exists.
"""
import glob
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
R = ROOT / "results"


def j(p):
    return json.loads(Path(p).read_text())


base = j(R / "baseline.json")
cases = {c["id"]: c for c in (j(f) for f in sorted(glob.glob(str(ROOT / "bench/cases/*.json"))))}
inj = {c["id"]: c for c in (j(f) for f in sorted(glob.glob(str(ROOT / "bench/injection/*.json"))))}

explorer = []
for row in base["cases"]:
    c = cases[row["id"]]
    from aegis.detector import match_source  # noqa: E402
    rules = row["rules"]
    var = [{"code": v, "kind": "vulnerable", "caught": any(match_source(r, v) for r in rules)} for v in c["variants_pos"]]
    var += [{"code": v, "kind": "safe", "caught": any(match_source(r, v) for r in rules)} for v in c["variants_neg"]]
    explorer.append({"id": c["id"], "cwe": c["cwe"], "title": c["title"], "reference": c["reference"],
                     "pre": c["pre"], "post": c["post"], "noise": row["noise"],
                     "rules": [{k: r[k] for k in ("call", "kwargs", "args", "source") if r.get(k)} for r in rules],
                     "rejected": row["rejected"], "variants": var})

models = []
for f in sorted(glob.glob(str(R / "*.json"))):
    name = Path(f).stem
    if name in ("baseline", "fleet", "pack") or name.startswith(("real-", "fleet")):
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
        "real": real, "corpus_files": base.get("config", {}).get("corpus_files")}

src = (ROOT / "site" / "index.src.html").read_text()
out = src.replace("/*DATA*/null", json.dumps(data, separators=(",", ":")).replace("</", "<\\/"))
(ROOT / "site" / "index.html").write_text(out)
print(f"site/index.html: {len(out) // 1024} KB, {len(explorer)} cases, {len(models)} model runs")
