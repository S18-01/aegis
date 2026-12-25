"""OpenVEX from evidence, with an optional model-written explanation.

The status is decided by analysis (versions + reachability), never by a model.
A model may draft the human-readable impact statement. The draft is kept only if:
  * it states the same status the analysis reached
  * every code identifier it mentions (dotted names, file:line) appears in the evidence
Otherwise it's dropped and a templated statement is used. Both outcomes are logged.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import re

from .reach import Reach

STATUS_WORDS = {
    "affected": re.compile(r"\b(is|are)\s+affected\b|\breachable\b", re.I),
    "not_affected": re.compile(r"\bnot\s+affected\b|\bnot\s+reachable\b|\bunreachable\b", re.I),
    "under_investigation": re.compile(r"\bunder investigation\b|\bcannot (be )?(determined|confirm)", re.I),
}
IDENT = re.compile(r"\b[\w-]+\.py:\d+\b|\b[A-Za-z_][\w]*(?:\.[A-Za-z_<>][\w<>]*)+\b")


def template(svc: str, pkg: str, version: str, r: Reach) -> str:
    if r.status == "affected":
        p = r.paths[0]
        return (f"{svc} uses {pkg} {version} and calls the vulnerable code: {' -> '.join(p['chain'])} "
                f"reaches {p['call']} at {p['site']} (entry: {p['entry']}).")
    if r.status == "not_affected":
        return f"{svc} is not affected: {r.detail}."
    return f"{svc} is under investigation: {r.detail}."


def evidence_terms(svc: str, pkg: str, version: str, r: Reach, symbols) -> set[str]:
    terms = {svc, pkg, version, *(symbols or [])}
    for p in r.paths:
        terms |= set(p["chain"]) | {p["call"], p["site"]}
    for u in r.unreached_calls:
        terms |= {u["func"], u["call"], u["site"]}
    for q, s, ln in r.dynamic:
        terms |= {q, s}
    # allow short forms of qualified names (yaml.load for "yaml.load", config.parse_cart for checkout.config.parse_cart)
    short = set()
    for t in list(terms):
        parts = t.split(".")
        for i in range(len(parts) - 1):
            short.add(".".join(parts[i:]))
    return terms | short


def grounded(draft: str, status: str, terms: set[str]) -> tuple[bool, str]:
    said = [s for s, rx in STATUS_WORDS.items() if rx.search(draft)]
    if status == "affected" and "not_affected" in said:
        return False, "draft contradicts analysis (says not affected)"
    if status not in said:
        return False, f"draft does not state the analysed status ({status})"
    if status != "affected" and "affected" in said and "not_affected" not in said:
        return False, "draft contradicts analysis (says affected)"
    unknown = [i for i in IDENT.findall(draft) if i not in terms and not re.fullmatch(r"\d+(\.\d+)+", i)]
    if unknown:
        return False, f"mentions identifiers not in the evidence: {unknown[:3]}"
    return True, "ok"


def draft_with_model(client, svc, pkg, version, adv_id, r: Reach, budget_tokens=300):
    ev = {"service": svc, "package": pkg, "version": version, "advisory": adv_id, "status": r.status,
          "detail": r.detail, "paths": r.paths[:3], "unreachable_calls": r.unreached_calls[:3],
          "dynamic": r.dynamic[:3]}
    msgs = [{"role": "system", "content": "Write a two-sentence VEX impact statement for engineers. Use only facts in the "
                                          "evidence JSON. State the status exactly as given. Do not invent function names. "
                                          "Reply with plain text, no JSON."},
            {"role": "user", "content": json.dumps(ev)}]
    text, _ = client.complete(msgs, budget_tokens, 120)
    return text.strip()


def statement(svc, pkg, version, adv, r: Reach, symbols, client=None, log=None) -> dict:
    stmt = template(svc, pkg, version, r)
    origin = "template"
    if client is not None:
        try:
            d = draft_with_model(client, svc, pkg, version, adv["id"], r)
            ok, why = grounded(d, r.status, evidence_terms(svc, pkg, version, r, symbols))
            if log is not None:
                log.append({"service": svc, "advisory": adv["id"], "draft": d, "kept": ok, "why": why})
            if ok:
                stmt, origin = d, f"model:{getattr(client, 'model', '?')}"
        except Exception as e:  # model down: template stands
            if log is not None:
                log.append({"service": svc, "advisory": adv["id"], "error": str(e)})
    s = {"vulnerability": {"name": adv["id"], "aliases": adv.get("aliases", [])},
         "products": [{"@id": f"pkg:generic/{svc}", "subcomponents": [{"@id": f"pkg:pypi/{pkg}@{version}"}]}],
         "status": r.status, "impact_statement" if r.status == "not_affected" else "status_notes": stmt,
         "variantry_evidence": {"paths": r.paths, "unreachable_calls": r.unreached_calls,
                            "dynamic": [{"func": q, "call": s_, "line": ln} for q, s_, ln in r.dynamic],
                            "statement_origin": origin}}
    if r.justification:
        s["justification"] = r.justification
    if r.status == "affected":
        s["action_statement"] = f"Upgrade {pkg} to a fixed version, or stop passing untrusted input to {r.paths[0]['call']}."
    return s


def document(statements: list[dict], author="variantry") -> dict:
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()
    body = json.dumps(statements, sort_keys=True).encode()
    return {"@context": "https://openvex.dev/ns/v0.2.0",
            "@id": f"https://variantry.local/vex/{hashlib.sha256(body).hexdigest()[:16]}",
            "author": author, "timestamp": now, "version": 1, "statements": statements}
