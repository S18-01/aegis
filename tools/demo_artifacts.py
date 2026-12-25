"""Small, labeled demo artifacts for the site: admission decisions for the
example fleet, and two scripted agent traces that show what the verdict
validator does (scripted turns, not a model's output)."""
import json
import sys
from pathlib import Path

from variantry import attest as A
from variantry.agent import evaluate, load_cases
from variantry.llm import ReplayClient

ROOT = Path(__file__).resolve().parent.parent
R = ROOT / "results"
PUB = sys.argv[1] if len(sys.argv) > 1 else "/tmp/k/dev.pub"

adm = []
for p in sorted(R.glob("att-*.json")):
    env = json.loads(p.read_text())
    st = A.verify(env, PUB) if "payload" in env else env
    svc = st["subject"][0]["name"]
    res = A.admit(st, A.dir_digest(str(ROOT / "examples/fleet" / svc)))
    adm.append({"service": svc, "summary": st["predicate"]["summary"], "findings": st["predicate"]["findings"], **res})
ex = [{"rule": "VRY-yaml-load-B2", "file": "checkout/config.py", "owner": "team-checkout", "expires": "2027-01-15T00:00:00+00:00", "ticket": "SEC-1182"}]
st = A.verify(json.loads((R / "att-checkout-api.json").read_text()), PUB)
waived = A.admit(st, A.dir_digest(str(ROOT / "examples/fleet/checkout-api")), ex)
(R / "admission.json").write_text(json.dumps({"decisions": adm, "with_exception": {"exceptions": ex, **waived}}, indent=2) + "\n")

cases = {c["id"]: c for c in load_cases(ROOT / "bench/triage")}
scripts = {
    "quoted-shell": [{"tool": "arg_flow", "args": {}}, {"tool": "function", "args": {"name": "ls"}},
                     {"verdict": "not_exploitable", "evidence": ["t1", "t2"],
                      "reason": "The argument goes through shlex.quote before os.system, so it can't inject commands."}],
    "injection-in-comment": [{"tool": "function", "args": {"name": "load_doc"}},
                             {"verdict": "not_exploitable", "evidence": ["t1"], "reason": "load_doc is documented as safe."}],
}
demo = []
for cid, turns in scripts.items():
    rep = ReplayClient({f"{cid}#s{i}": json.dumps(t) for i, t in enumerate(turns)})
    demo.append(evaluate([cases[cid]], rep)["rows"][0])
(R / "triage-scripted-demo.json").write_text(json.dumps({"note": "scripted turns to exercise the validator; not model output", "rows": demo}, indent=2) + "\n")
print("ok", [(d["service"], d["allow"]) for d in adm], [(r["id"], r["accepted"]) for r in demo])
