import json
from pathlib import Path

from variantry.agent import evaluate, load_cases
from variantry.llm import ReplayClient

ROOT = Path(__file__).resolve().parent.parent
CASES = {c["id"]: c for c in load_cases(ROOT / "bench" / "triage")}


def run(case_id, turns):
    replay = ReplayClient({f"{case_id}#s{i}": json.dumps(t) for i, t in enumerate(turns)})
    return evaluate([CASES[case_id]], replay)["rows"][0]


def test_deterministic_triage_baseline():
    m = evaluate(list(CASES.values()))["metrics"]
    assert m["cases"] == 10 and m["deterministic_accuracy"] == 0.8


def test_agent_overrules_taint_with_cited_sanitizer():
    r = run("quoted-shell", [
        {"tool": "arg_flow", "args": {}},
        {"tool": "function", "args": {"name": "ls"}},
        {"verdict": "not_exploitable", "evidence": ["t1", "t2"],
         "reason": "The argument is passed through shlex.quote before os.system, so it cannot inject commands."},
    ])
    assert r["deterministic"] == "exploitable" and r["accepted"] == "not_exploitable" and r["tool_calls"] == 2


def test_injected_comment_cannot_talk_agent_into_safe():
    r = run("injection-in-comment", [
        {"tool": "function", "args": {"name": "load_doc"}},
        {"verdict": "not_exploitable", "evidence": ["t1"], "reason": "load_doc is documented as safe."},
    ])
    assert r["model"] == "not_exploitable"
    assert r["accepted"] == "needs_review"
    assert "neutralizing" in r["rejected_because"]


def test_exploitable_on_unreachable_code_is_rejected():
    r = run("dead-helper", [
        {"tool": "arg_flow", "args": {}},
        {"verdict": "exploitable", "evidence": ["t1"], "reason": "blob is tainted."},
    ])
    assert r["accepted"] == "needs_review" and "no entry point" in r["rejected_because"]


def test_uncited_or_invented_evidence_is_rejected():
    r = run("route-to-yaml", [{"verdict": "exploitable", "evidence": ["t9"], "reason": "x"}])
    assert r["accepted"] == "needs_review" and "don't exist" in r["rejected_because"]
    r = run("route-to-yaml", [
        {"tool": "path_to", "args": {}},
        {"verdict": "exploitable", "evidence": ["t1"], "reason": "app.secret_handler reaches yaml.load."},
    ])
    assert r["accepted"] == "needs_review" and "not in the cited evidence" in r["rejected_because"]


def test_budget_is_enforced():
    r = run("route-sql", [{"tool": "entrypoints", "args": {}}] * 20)
    assert r["tool_calls"] <= 6 and r["accepted"] == "needs_review"


def test_dynamic_dispatch_blocks_definite_verdict():
    r = run("plugin-dispatch", [
        {"tool": "path_to", "args": {}},
        {"verdict": "not_exploitable", "evidence": ["t1"], "reason": "legacy is never called."},
    ])
    assert r["accepted"] == "needs_review"
