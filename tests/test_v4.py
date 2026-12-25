import json
import urllib.request
from pathlib import Path

import pytest

from variantry import authz, github, ingest, ledger, origin, owners
from variantry.service import Store, serve

ROOT = Path(__file__).resolve().parent.parent
FLEET = ROOT / "examples" / "fleet"
OUT = ROOT / "examples" / "scanner-output"
SARIFS = sorted(str(p) for p in OUT.glob("*.sarif"))
ADVS = [json.loads(p.read_text()) for p in (ROOT / "examples" / "advisories").glob("*.json")]


@pytest.fixture(scope="module")
def triaged():
    return ingest.run(str(FLEET), SARIFS, ADVS, json.loads((OUT / "labels.json").read_text()))


def test_ingest_never_closes_a_real_vulnerability(triaged):
    m = triaged["metrics"]
    assert m["wrong_closures"] == 0 and m["missed_exploitable"] == 0
    assert m["duplicates_merged"] >= 6 and m["human_triage_reduction"] > 0.85
    assert len(m["tools"]) == 4


def test_ingest_evidence_kinds(triaged):
    by = {f"{i['file']}:{i['line']}": i for i in triaged["issues"]}
    item = next(i for k, i in by.items() if "catalog-api/app.py" in k and "typed by the route" in i["why"])
    assert item["verdict"] == "not_exploitable"
    dead = next(i for i in triaged["issues"] if i["file"] == "report-worker/worker.py")
    assert dead["verdict"] == "not_exploitable" and "no entry point" in dead["why"]
    unused = [i for i in triaged["issues"] if i["kind"] == "dep" and "never imported" in i["why"]]
    assert len(unused) >= 4
    xxe = next(i for i in triaged["issues"] if i["file"] == "ledger-java/src/Importer.java")
    assert set(xxe["tools"]) == {"CodeQL", "Semgrep OSS"} and xxe["owners"] == ["@team-ledger", "@jvm-guild"]


def test_authz_benchmark_and_fleet():
    m = authz.evaluate(str(ROOT / "bench" / "authz"))["metrics"]
    assert m["precision"] == 1.0 and m["recall"] == 1.0
    kinds = {(f["handler"], f["kind"]) for f in authz.scan(str(FLEET))}
    assert ("order", "idor") in kinds and ("export_orders", "missing_authn") in kinds
    assert not any(h == "my_order" for h, _ in kinds) and not any(h == "item" for h, _ in kinds)


def test_origin_checks():
    res = origin.run(str(FLEET))["services"]
    checks = {(s, i["check"]) for s, items in res.items() for i in items}
    assert ("billing-cron", "typosquat") in checks and ("billing-cron", "dependency-confusion") in checks
    assert ("ledger-java", "insecure-repository") in checks and ("payments-go", "go-sum-missing") in checks
    assert ("checkout-api", "typosquat") not in checks


def test_codeowners_last_match_wins():
    r = owners.parse("* @all\n/a/ @team-a\n/a/b.py @team-b\n*.java @jvm\n")
    assert owners.owners_for(r, "a/b.py") == ["@team-b"] and owners.owners_for(r, "a/c.py") == ["@team-a"]
    assert owners.owners_for(r, "x/Y.java") == ["@jvm"] and owners.owners_for(r, "z.txt") == ["@all"]


def test_ledger_time_to_fix(triaged):
    led = ledger.update({}, triaged, ledger._now("2027-01-01T00:00:00Z"))
    gone = dict(triaged, issues=[i for i in triaged["issues"] if i["file"] != "checkout-api/checkout/config.py"])
    led = ledger.update(led, gone, ledger._now("2027-01-03T00:00:00Z"))
    rep = ledger.report(led)
    assert rep["fixed_this_run"] == 1 and rep["time_to_fix_days_median"] == 2.0
    led = ledger.update(led, triaged, ledger._now("2027-01-05T00:00:00Z"))
    assert ledger.report(led)["reopened"] == 1


def test_github_outputs(triaged):
    s = github.triaged_sarif(triaged)
    res = s["runs"][0]["results"]
    assert all(("suppressions" in r) == (r["properties"]["variantry"]["verdict"] == "not_exploitable") for r in res)
    rv = github.review(triaged, ["catalog-api/app.py"])
    assert rv["event"] == "REQUEST_CHANGES" and all(c["path"] == "catalog-api/app.py" for c in rv["comments"])
    assert github._suggestion("@@ -3,3 +3,3 @@\n a\n-b\n+B\n c\n") == ("B", 4)
    assert github._suggestion("@@ -7,2 +7,3 @@\n x\n+y\n z\n") == ("x\ny", 7)
    cr = github.check_run(triaged)
    assert cr["conclusion"] == "failure" and len(cr["output"]["annotations"]) <= 50


def test_service_rest_and_router(tmp_path):
    st = Store(str(FLEET), str(ROOT / "results"))
    srv = serve(st, 18767, background=True)
    try:
        get = lambda p: json.loads(urllib.request.urlopen(f"http://127.0.0.1:18767{p}", timeout=5).read())
        assert {s["service"] for s in get("/v1/services")} >= {"checkout-api", "payments-go"}
        assert get("/v1/services/billing-cron/dependencies/reqeusts")["origin"][0]["check"] in ("typosquat", "no-hash")
        req = urllib.request.Request("http://127.0.0.1:18767/v1/ask", data=json.dumps({"question": "can payments-go deploy?"}).encode(), method="POST")
        a = json.loads(urllib.request.urlopen(req, timeout=5).read())
        assert a["routed_to"] == {"tool": "admission", "service": "payments-go"}
        with pytest.raises(urllib.error.HTTPError):
            urllib.request.urlopen("http://127.0.0.1:18767/v1/services/nope/build", timeout=5)
        assert b"variantry_open_issues" in urllib.request.urlopen("http://127.0.0.1:18767/metrics", timeout=5).read()
    finally:
        srv.shutdown()


class BadRouter:
    model = "bad"

    def complete(self, *a, **k):
        return json.dumps({"tool": "delete_everything", "service": "prod"}), {}


def test_router_rejects_invalid_model_pick():
    st = Store(str(FLEET), str(ROOT / "results"))
    assert st.route("what went into checkout-api?", BadRouter()) == {"tool": "build", "service": "checkout-api"}
