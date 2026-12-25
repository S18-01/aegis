"""Assurance signal: a signed in-toto attestation of what Variantry found, and an
admission decision that consumes it.

    variantry attest create --subject-dir services/checkout-api --pack pack.json --pub dev.pub \\
        --fleet results/fleet.json --triage results/triage.json --out att.json --key dev.key
    variantry attest verify att.json --pub dev.pub
    variantry admit att.json --pub dev.pub [--exceptions exceptions.json]

The predicate records the rule pack it used (digest + how it was verified),
the findings, and for each finding whether it is reachable and how triage
judged it. Admission denies when a reachable, exploitable finding has no
valid exception, when the pack wasn't verified, or when the attestation is
stale. The same policy ships as Rego (policy/variantry.rego) and as a Kyverno
verifyImages rule (policy/kyverno-variantry.yaml) for clusters, where CI signs
the attestation keyless with `cosign attest`.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import os
from pathlib import Path

PREDICATE_TYPE = "https://github.com/S18-01/variantry/assurance/v1"
PAYLOAD_TYPE = "application/vnd.in-toto+json"
MAX_AGE_DAYS = 7


def dir_digest(root: str) -> str:
    """Deterministic digest of a source tree (sorted relative paths + file hashes)."""
    h = hashlib.sha256()
    for dp, dn, fn in os.walk(root):
        dn[:] = sorted(d for d in dn if d not in ("__pycache__", ".git"))
        for f in sorted(fn):
            p = os.path.join(dp, f)
            h.update(os.path.relpath(p, root).encode() + b"\0" + hashlib.sha256(Path(p).read_bytes()).digest())
    return h.hexdigest()


def statement(subject_name: str, subject_sha256: str, predicate: dict) -> dict:
    return {"_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": subject_name, "digest": {"sha256": subject_sha256}}],
            "predicateType": PREDICATE_TYPE, "predicate": predicate}


def predicate(service: str, pack: dict, pack_verification: str, scan: list[dict], fleet_rows: list[dict],
              triage_rows: list[dict] | None = None, service_dir: str | None = None) -> dict:
    sbom = None
    if service_dir and Path(service_dir, "sbom.cdx.json").exists():
        raw = Path(service_dir, "sbom.cdx.json").read_bytes()
        bom = json.loads(raw)
        usage = [next((p["value"] for p in c.get("properties", []) if p["name"] == "variantry:usage"), "unknown")
                 for c in bom.get("components", [])]
        sbom = {"digest": "sha256:" + hashlib.sha256(raw).hexdigest(), "format": "CycloneDX " + bom.get("specVersion", "?"),
                "components": len(usage), "not_imported": usage.count("not-imported")}
    status = next((r for r in fleet_rows if r["service"] == service), None)
    tri = {(t["finding"]["file"], t["finding"]["line"]): t for t in (triage_rows or [])}
    findings, graphs = [], {}
    for s in scan:
        t = tri.get((s["file"], s["line"]))
        reachable = bool(status and status["status"] == "affected" and any(
            p["site"].split(":")[0] == os.path.basename(s["file"]) and int(p["site"].split(":")[1]) == s["line"]
            for p in status.get("paths", [])))
        analysed = bool(status) and status["status"] in ("affected", "not_affected") and s["file"].endswith(".py")
        default = ("exploitable" if reachable else "not_exploitable") if analysed else "needs_review"
        path = next((pp["chain"] for pp in (status or {}).get("paths", [])
                     if pp["site"] == f"{os.path.basename(s['file'])}:{s['line']}"), None) if reachable else None
        lang = {".go": "go", ".java": "java"}.get(os.path.splitext(s["file"])[1])
        if lang and service_dir:
            from . import reach_facts as RF
            g = graphs.setdefault(lang, RF.build(service_dir, lang))
            rule = next((r for r in pack["rules"] if r["id"] == s["rule"]), {})
            default, rr = RF.triage(g, rule, s["file"], s["line"])
            reachable, analysed, path = rr["status"] == "reachable", rr["status"] != "unknown", rr.get("path")
        findings.append({"rule": s["rule"], "file": s["file"], "line": s["line"], "reachable": reachable,
                         "reachability_analysed": analysed, "path": path, "triage": (t or {}).get("accepted", default)})
    return {
        "scanner": {"name": "variantry", "version": "0.2.0"},
        "pack": {"digest": pack["digest"], "rules": len(pack["rules"]), "verification": pack_verification,
                 "verified": not pack_verification.startswith("UNVERIFIED")},
        "timestamp": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        "vex_status": status["status"] if status else "not_present",
        "sbom": sbom,
        "findings": findings,
        "summary": {"findings": len(findings),
                    "reachable_exploitable": sum(1 for f in findings if f["reachable"] and f["triage"] == "exploitable"),
                    "needs_review": sum(1 for f in findings if f["triage"] == "needs_review")},
    }


# ------------------------- DSSE (dev signing) -----------------------------

def _pae(payload_type: str, payload: bytes) -> bytes:
    t = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(payload), payload)


def sign(stmt: dict, key_path: str) -> dict:
    from cryptography.hazmat.primitives import serialization
    key = serialization.load_pem_private_key(Path(key_path).read_bytes(), None)
    payload = json.dumps(stmt, sort_keys=True, separators=(",", ":")).encode()
    sig = key.sign(_pae(PAYLOAD_TYPE, payload))
    pub = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return {"payloadType": PAYLOAD_TYPE, "payload": base64.b64encode(payload).decode(),
            "signatures": [{"keyid": hashlib.sha256(pub).hexdigest()[:16], "sig": base64.b64encode(sig).decode()}]}


class AttestationError(Exception):
    pass


def verify(env: dict, pub_path: str) -> dict:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    if env.get("payloadType") != PAYLOAD_TYPE:
        raise AttestationError("not an in-toto DSSE envelope")
    pub = serialization.load_pem_public_key(Path(pub_path).read_bytes())
    payload = base64.b64decode(env["payload"])
    for s in env.get("signatures", []):
        try:
            pub.verify(base64.b64decode(s["sig"]), _pae(env["payloadType"], payload))
            stmt = json.loads(payload)
            if stmt.get("predicateType") != PREDICATE_TYPE:
                raise AttestationError("unexpected predicate type")
            return stmt
        except InvalidSignature:
            continue
    raise AttestationError("no valid signature")


# ------------------------------ admission ---------------------------------

def admit(stmt: dict, subject_sha256: str | None = None, exceptions: list[dict] | None = None,
          now: dt.datetime | None = None, max_age_days: int = MAX_AGE_DAYS, strict: bool = False) -> dict:
    """Same rules as policy/variantry.rego. Returns {"allow", "deny": [...], "warn": [...], "waived": [...]}.
    needs_review findings warn by default and deny under strict (the Enforce stage of a rollout)."""
    now = now or dt.datetime.now(dt.timezone.utc)
    p = stmt["predicate"]
    deny, waived, warn = [], [], []
    if subject_sha256 and stmt["subject"][0]["digest"]["sha256"] != subject_sha256:
        deny.append("attestation is for a different artifact")
    if not p["pack"]["verified"]:
        deny.append("scan used an unverified rule pack")
    if p.get("sbom") is None:
        warn.append("no SBOM bound to the attestation")
    prov = p.get("provenance")
    if prov is None:
        (deny if strict else warn).append("no verified build provenance")
    else:
        deny += [f"build provenance: {m}" for m in prov.get("deny", [])]
        warn += [f"build provenance: {m}" for m in prov.get("warn", [])]
    for o in (p.get("origin") or {}).get("high", []):
        ex = next((e for e in exceptions or [] if e.get("check") == o["check"]), None)
        if ex and ex.get("owner") and dt.datetime.fromisoformat(ex["expires"]) > now:
            waived.append({**o, "owner": ex["owner"], "expires": ex["expires"]})
        else:
            deny.append(f"dependency origin: {o['why']}")
    for o in (p.get("origin") or {}).get("medium", []):
        (deny if strict else warn).append(f"dependency origin: {o['why']}")
    age = now - dt.datetime.fromisoformat(p["timestamp"])
    if age > dt.timedelta(days=max_age_days):
        deny.append(f"attestation is {age.days} days old (max {max_age_days})")
    for f in p["findings"]:
        if f["triage"] == "needs_review":
            (deny if strict else warn).append(f"finding {f['rule']} at {f['file']}:{f['line']} needs review")
            continue
        if not (f["reachable"] and f["triage"] == "exploitable"):
            continue
        ex = next((e for e in exceptions or [] if e.get("rule") == f["rule"] and e.get("file") == f["file"]), None)
        if ex and ex.get("owner") and dt.datetime.fromisoformat(ex["expires"]) > now:
            waived.append({**f, "owner": ex["owner"], "expires": ex["expires"], "ticket": ex.get("ticket")})
        else:
            why = "expired exception" if ex else "no exception"
            deny.append(f"reachable exploitable finding {f['rule']} at {f['file']}:{f['line']} ({why})")
    return {"allow": not deny, "deny": deny, "warn": warn, "waived": waived}


def main(argv=None):
    import argparse
    import sys
    ap = argparse.ArgumentParser(prog="variantry attest")
    sp = ap.add_subparsers(dest="cmd", required=True)
    c = sp.add_parser("create")
    c.add_argument("--service", required=True, help="service name in the fleet results")
    c.add_argument("--subject-dir", required=True)
    c.add_argument("--pack", required=True)
    c.add_argument("--pack-verification", default="UNVERIFIED")
    c.add_argument("--sarif", required=True)
    c.add_argument("--fleet", required=True)
    c.add_argument("--triage")
    c.add_argument("--ingest", help="cross-tool triage results (variantry.ingest): attest all scanners' findings")
    c.add_argument("--origin", help="dependency origin results (variantry.origin)")
    c.add_argument("--provenance", help="build provenance verification result (variantry.provenance verify --out)")
    c.add_argument("--key")
    c.add_argument("--out", required=True)
    v = sp.add_parser("verify")
    v.add_argument("envelope")
    v.add_argument("--pub", required=True)
    d = sp.add_parser("admit")
    d.add_argument("envelope")
    d.add_argument("--pub", required=True)
    d.add_argument("--subject-dir")
    d.add_argument("--exceptions")
    d.add_argument("--strict", action="store_true", help="needs_review findings deny (Enforce stage)")
    a = ap.parse_args(argv)
    if a.cmd == "create":
        pack = json.loads(Path(a.pack).read_text())
        runs = json.loads(Path(a.sarif).read_text())["runs"][0]["results"]
        scan = [{"rule": r["ruleId"], "file": r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].split("/", 1)[-1],
                 "line": r["locations"][0]["physicalLocation"]["region"]["startLine"]}
                for r in runs if r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith(a.service + "/")]
        tri = json.loads(Path(a.triage).read_text())["rows"] if a.triage else None
        pred = predicate(a.service, pack, a.pack_verification, scan, json.loads(Path(a.fleet).read_text())["rows"], tri,
                         a.subject_dir)
        if a.ingest:
            issues = [i for i in json.loads(Path(a.ingest).read_text())["issues"] if i["file"].split("/", 1)[0] == a.service]
            by_loc = {(f["file"], f["line"]): f for f in pred["findings"]}
            for i in issues:
                rel = i["file"].split("/", 1)[1]
                if (rel, i["line"]) in by_loc:  # cross-tool triage has the fuller evidence: it wins
                    f = by_loc[(rel, i["line"])]
                    f.update(triage=i["verdict"], reachable=i["evidence"].get("path") is not None or i["verdict"] == "exploitable",
                             path=i["evidence"].get("path") or f.get("path"), reachability_analysed=True,
                             tools=sorted(set(i["tools"]) | {"variantry"}), why=i["why"])
                    continue
                pred["findings"].append({"rule": ",".join(i["reported_by"]), "file": rel, "line": i["line"],
                                         "reachable": i["evidence"].get("path") is not None or i["verdict"] == "exploitable",
                                         "reachability_analysed": True, "path": i["evidence"].get("path"),
                                         "triage": i["verdict"], "tools": i["tools"], "why": i["why"]})
            f = pred["findings"]
            pred["summary"] = {"findings": len(f), "reachable_exploitable": sum(1 for x in f if x["reachable"] and x["triage"] == "exploitable"),
                               "needs_review": sum(1 for x in f if x["triage"] == "needs_review"),
                               "tools": sorted({t for x in f for t in x.get("tools", ["variantry"])})}
        if a.origin:
            items = json.loads(Path(a.origin).read_text())["services"].get(a.service, [])
            pred["origin"] = {"high": [{"check": i["check"], "why": i["why"]} for i in items if i["severity"] == "high"],
                              "medium": [{"check": i["check"], "why": i["why"]} for i in items if i["severity"] == "medium"]}
        if a.provenance:
            pv = json.loads(Path(a.provenance).read_text())
            pred["provenance"] = {"verified": pv["verified"], "builder": pv.get("builder"), "signature": pv.get("signature"),
                                  "source": pv.get("source", {}).get("digest"), "deny": pv["deny"], "warn": pv["warn"],
                                  "not_in_build": pv.get("not_in_build", []), "used": pv.get("used", [])}
        st = statement(a.service, dir_digest(a.subject_dir), pred)
        out = sign(st, a.key) if a.key else st
        Path(a.out).write_text(json.dumps(out, indent=2) + "\n")
        print(json.dumps(pred["summary"]))
        return 0
    env = json.loads(Path(a.envelope).read_text())
    try:
        st = verify(env, a.pub)
    except AttestationError as e:
        print("REFUSED:", e)
        return 2
    if a.cmd == "verify":
        print("verified:", st["subject"][0]["name"], st["predicate"]["summary"])
        return 0
    ex = json.loads(Path(a.exceptions).read_text()) if a.exceptions else []
    res = admit(st, dir_digest(a.subject_dir) if a.subject_dir else None, ex, strict=a.strict)
    print(json.dumps(res, indent=2))
    return 0 if res["allow"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
