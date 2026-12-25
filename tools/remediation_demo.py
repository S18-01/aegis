"""Two-run remediation demo for the ledger, with simulated timestamps:
run 1 on the fleet as it is; then every *safe* verified fix-forward patch is
applied to a copy of the fleet, the scanners' findings for patched lines drop
out (the code no longer matches), and run 2 is folded in 3 days later.
Writes results/ledger.json and results/ledger-report.json."""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from variantry import ingest, ledger  # noqa: E402
from variantry.match import match  # noqa: E402

fix = json.loads((ROOT / "results/autofix.json").read_text())
pack = json.loads((ROOT / "results/pack.json").read_text())
sarifs = sorted(str(p) for p in (ROOT / "examples/scanner-output").glob("*.sarif"))
advs = [json.loads(p.read_text()) for p in (ROOT / "examples/advisories").glob("*.json")]
labels = json.loads((ROOT / "examples/scanner-output/labels.json").read_text())

led = {}
r1 = ingest.run(str(ROOT / "examples/fleet"), sarifs, advs, labels, str(ROOT / "results/autofix.json"))
led = ledger.update(led, r1, ledger._now("2027-01-04T09:00:00Z"))

with tempfile.TemporaryDirectory() as d:
    fleet2 = Path(d) / "fleet"
    shutil.copytree(ROOT / "examples/fleet", fleet2)
    applied = []
    for p in fix["patches"]:
        if p["status"] == "verified" and p["label"] == "safe":
            r = subprocess.run(["patch", "-p1", "-s", "-d", str(fleet2)], input=p["diff"], text=True, capture_output=True)
            if r.returncode == 0:
                applied.append((p["file"], p["line"]))
    # drop scanner results on patched lines (re-running the real scanners does this in CI)
    out_sarifs = []
    for s in sarifs:
        doc = json.loads(Path(s).read_text())
        for run in doc["runs"]:
            loc = lambda x: (x["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                             x["locations"][0]["physicalLocation"]["region"]["startLine"])
            run["results"] = [x for x in run["results"]
                              if not any(loc(x)[0] == f and abs(loc(x)[1] - ln) <= 3 for f, ln in applied)]
        q = Path(d) / Path(s).name
        q.write_text(json.dumps(doc))
        out_sarifs.append(str(q))
    r2 = ingest.run(str(fleet2), out_sarifs, advs, labels, None)
led = ledger.update(led, r2, ledger._now("2027-01-07T09:00:00Z"))
(ROOT / "results/ledger.json").write_text(json.dumps(led, indent=2) + "\n")
rep = ledger.report(led)
rep["applied_safe_patches"] = len(applied)
rep["note"] = "simulated two-run timeline; timestamps are illustrative"
(ROOT / "results/ledger-report.json").write_text(json.dumps(rep, indent=2) + "\n")
print(json.dumps(rep, indent=2))
