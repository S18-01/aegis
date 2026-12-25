import json
import shutil
from pathlib import Path

from variantry import exposure as X
from variantry.service import Store

ROOT = Path(__file__).resolve().parents[1]
FLEET, RESULTS = ROOT / "examples" / "fleet", ROOT / "results"


def test_query_uses_build_evidence_and_reachability():
    ix = X.Index(str(FLEET), str(RESULTS))
    advs = [json.loads(p.read_text()) for p in sorted((ROOT / "examples" / "advisories").glob("*.json"))]
    res = X.query(ix, advs)
    by = {(r["service"], r["advisory"]): r for r in res["rows"]}
    co = by[("checkout-api", "EXAMPLE-PYYAML-FULLLOAD")]
    assert co["verdict"] == "exposed" and co["path"] and co["owners"] == ["@team-checkout"]
    assert by[("search-api", "EXAMPLE-PYYAML-FULLLOAD")]["verdict"] == "not-affected"
    assert co["fix_version"] == "5.4"


def test_declared_only_and_transitive(tmp_path):
    ix = X.Index(str(FLEET), str(RESULTS))
    # golang.org/x/net is declared by payments-go but never linked
    r = X.query(ix, [X.synthetic("golang.org/x/net", "0.38.0", "Go")])["rows"]
    pay = next(x for x in r if x["service"] == "payments-go")
    assert pay["verdict"] == "declared-only" and "not linked" in pay["why"]
    # werkzeug is in checkout-api's build but not in its SBOM: exposure still finds it
    r = X.query(ix, [X.synthetic("werkzeug", "99")])["rows"]
    w = next(x for x in r if x["service"] == "checkout-api")
    assert w["declared"] is None and w["built"] and w["in_build"] == "yes"


def test_dedupes_multi_range_advisories():
    ix = X.Index(str(FLEET), str(RESULTS))
    a = X.synthetic("pyyaml", "5.4")
    a["affected"] = a["affected"] * 3
    rows = X.query(ix, [a])["rows"]
    assert len(rows) == len({(r["service"], r["package"]) for r in rows})


def test_sweep_over_advisory_database_layout(tmp_path):
    d = tmp_path / "advisories" / "github-reviewed" / "2024" / "01" / "GHSA-test-0000-0000"
    d.mkdir(parents=True)
    adv = X.synthetic("jinja2", "3.1.3")
    adv["id"] = "GHSA-test-0000-0000"
    (d / "GHSA-test-0000-0000.json").write_text(json.dumps(adv))
    ix = X.Index(str(FLEET), str(RESULTS))
    got = list(X.advisories_for(str(tmp_path), ix.packages()))
    assert [a["id"] for a in got] == ["GHSA-test-0000-0000"]


def test_ask_routes_fleet_questions_to_exposure():
    s = Store(str(FLEET), str(RESULTS))
    r = s.answer("which services ship pyyaml below 5.4?")
    assert r["routed_to"] == {"tool": "exposure", "package": "pyyaml", "below": "5.4"}
    assert "checkout-api" in r["answer"]
