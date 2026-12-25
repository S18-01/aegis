import datetime as dt
import json
from pathlib import Path

import pytest

from variantry import attest as A
from variantry import pack as P

ROOT = Path(__file__).resolve().parent.parent


def stmt(findings, verified=True, ts=None):
    pred = {"pack": {"verified": verified, "digest": "sha256:x", "rules": 1, "verification": "ed25519:k"},
            "timestamp": ts or dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
            "findings": findings, "summary": {}}
    return A.statement("svc", "abc", pred)


BAD = {"rule": "R", "file": "a.py", "line": 3, "reachable": True, "triage": "exploitable"}


def test_admission_rules():
    assert A.admit(stmt([]), "abc")["allow"]
    assert not A.admit(stmt([BAD]), "abc")["allow"]
    assert A.admit(stmt([{**BAD, "reachable": False}]), "abc")["allow"]
    assert A.admit(stmt([{**BAD, "triage": "not_exploitable"}]), "abc")["allow"]
    assert not A.admit(stmt([], verified=False), "abc")["allow"]
    assert not A.admit(stmt([]), "other")["allow"]
    old = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=30)).isoformat()
    assert not A.admit(stmt([], ts=old), "abc")["allow"]


def test_exceptions_need_owner_and_future_expiry():
    soon = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=5)).isoformat()
    past = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1)).isoformat()
    ok = A.admit(stmt([BAD]), "abc", [{"rule": "R", "file": "a.py", "owner": "team", "expires": soon}])
    assert ok["allow"] and ok["waived"][0]["owner"] == "team"
    assert not A.admit(stmt([BAD]), "abc", [{"rule": "R", "file": "a.py", "owner": "team", "expires": past}])["allow"]
    assert not A.admit(stmt([BAD]), "abc", [{"rule": "R", "file": "a.py", "owner": "", "expires": soon}])["allow"]


def test_dsse_sign_verify_and_tamper(tmp_path):
    P.keygen(str(tmp_path / "k"), str(tmp_path / "k.pub"))
    env = A.sign(stmt([BAD]), str(tmp_path / "k"))
    assert A.verify(env, str(tmp_path / "k.pub"))["predicate"]["findings"][0]["rule"] == "R"
    import base64
    body = json.loads(base64.b64decode(env["payload"]))
    body["predicate"]["findings"] = []  # hide the finding
    env["payload"] = base64.b64encode(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).decode()
    with pytest.raises(A.AttestationError):
        A.verify(env, str(tmp_path / "k.pub"))


def test_dir_digest_changes_with_content(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    d1 = A.dir_digest(str(tmp_path))
    (tmp_path / "a.py").write_text("x = 2\n")
    assert A.dir_digest(str(tmp_path)) != d1


def test_needs_review_warns_or_denies_when_strict():
    f = {**BAD, "triage": "needs_review", "reachable": False}
    r = A.admit(stmt([f]), "abc")
    assert r["allow"] and r["warn"]
    assert not A.admit(stmt([f]), "abc", strict=True)["allow"]


def test_high_origin_risk_denies_unless_owned_exception():
    st = stmt([])
    st["predicate"]["origin"] = {"high": [{"check": "typosquat", "why": "reqeusts is 1 edit from requests"}], "medium": []}
    assert not A.admit(st, "abc")["allow"]
    soon = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=3)).isoformat()
    assert A.admit(st, "abc", [{"check": "typosquat", "owner": "team", "expires": soon}])["allow"]
