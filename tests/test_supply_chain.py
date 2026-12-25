import json
import shutil
from pathlib import Path

import pytest

from variantry import fleet, pack as P, reach as R, vex as V
from variantry.versions import cmp, osv_affected

ROOT = Path(__file__).resolve().parent.parent
FLEET = ROOT / "examples" / "fleet"
ADV = json.loads((ROOT / "examples" / "advisories" / "EXAMPLE-PYYAML-FULLLOAD.json").read_text())


@pytest.mark.parametrize("a,b,want", [("1.0", "1.0.0", 0), ("1.0a1", "1.0", -1), ("1.0.dev1", "1.0a1", -1),
                                      ("1.0.post1", "1.0", 1), ("1.0rc1", "1.0b2", 1), ("2!1.0", "5.0", 1),
                                      ("5.10", "5.9", 1), ("1.0+local", "1.0", 0)])
def test_pep440_order(a, b, want):
    assert cmp(a, b) == want


def test_osv_ranges():
    aff = {"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0"}, {"fixed": "2.5"},
                                                       {"introduced": "3.0"}, {"last_affected": "3.1"}]}]}
    got = {v: osv_affected(v, aff) for v in ["1.9", "2.0", "2.4.9", "2.5", "3.0.5", "3.1", "3.1.1"]}
    assert got == {"1.9": False, "2.0": True, "2.4.9": True, "2.5": False, "3.0.5": True, "3.1": True, "3.1.1": False}
    assert osv_affected("weird-version", {"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}]}]}) is None


def test_fleet_outcomes():
    rows, doc, _ = fleet.assess(str(FLEET), [ADV])
    by = {r["service"]: r for r in rows}
    assert by["checkout-api"]["status"] == "affected"
    assert by["checkout-api"]["paths"][0]["chain"] == ["app.import_cart", "checkout.config.parse_cart", "checkout.config._load"]
    assert by["report-worker"]["status"] == "not_affected" and by["report-worker"]["unreached"]  # dead legacy call
    assert by["plugin-host"]["status"] == "under_investigation"  # importlib dispatch
    assert by["billing-cron"]["status"] == "not_affected"  # never imported
    assert by["search-api"]["status"] == "not_affected" and "range" in by["search-api"]["why"]
    assert doc["@context"].startswith("https://openvex.dev/ns/")
    assert {s["status"] for s in doc["statements"]} == {"affected", "not_affected", "under_investigation"}


def test_no_symbols_is_never_a_no():
    g = R.build(str(FLEET / "checkout-api"))
    assert R.reachable(g, "pyyaml", None).status == "under_investigation"


class FakeModel:
    model = "fake"

    def __init__(self, text):
        self.text = text

    def complete(self, *a, **k):
        return self.text, {}


@pytest.mark.parametrize("draft,kept", [
    ("checkout-api is affected: app.import_cart reaches yaml.load at config.py:9.", True),
    ("checkout-api is not affected because the input is trusted.", False),         # contradicts analysis
    ("checkout-api is affected via checkout.api.unsafe_parse calling yaml.load.", False),  # invented function
    ("The service might have issues.", False),                                      # no status
])
def test_vex_draft_must_agree_and_be_grounded(draft, kept):
    g = R.build(str(FLEET / "checkout-api"))
    syms = ["yaml.load", "yaml.full_load"]
    r = R.reachable(g, "pyyaml", syms)
    log = []
    s = V.statement("checkout-api", "pyyaml", "5.3.1", ADV, r, syms, FakeModel(draft), log)
    assert log[0]["kept"] is kept
    assert s["status"] == "affected"  # the model never changes the status
    assert s["variantry_evidence"]["statement_origin"] == ("model:fake" if kept else "template")


def test_pack_sign_verify_tamper(tmp_path):
    pk = P.build([{"id": "R1", "call": "yaml.load", "kwargs": {"Loader": {"missing": True}}}], {"rules": {}})
    p = tmp_path / "pack.json"
    p.write_text(json.dumps(pk))
    P.keygen(str(tmp_path / "k"), str(tmp_path / "k.pub"))
    P.sign_ed25519(str(p), str(tmp_path / "k"))
    got, how = P.load_verified(str(p), pub=str(tmp_path / "k.pub"))
    assert got["rules"][0]["id"] == "R1" and how.startswith("ed25519:")
    with pytest.raises(P.PackError, match="unsigned"):
        P.load_verified(str(p))
    p.write_text(json.dumps(pk).replace('"missing": true', '"missing": false'))
    with pytest.raises(P.PackError, match="signature"):
        P.load_verified(str(p), pub=str(tmp_path / "k.pub"))


def test_pack_digest_catches_resigned_edits(tmp_path):
    pk = P.build([{"id": "R1", "call": "yaml.load"}], {"rules": {}})
    pk["rules"][0]["call"] = "print"  # edited, digest left stale
    p = tmp_path / "pack.json"
    p.write_text(json.dumps(pk))
    P.keygen(str(tmp_path / "k"), str(tmp_path / "k.pub"))
    P.sign_ed25519(str(p), str(tmp_path / "k"))  # even a valid signature over it
    with pytest.raises(P.PackError, match="digest"):
        P.load_verified(str(p), pub=str(tmp_path / "k.pub"))
