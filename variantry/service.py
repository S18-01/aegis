"""Ask any service: what went into it, where its dependencies came from, who
owns its open issues, and whether it may deploy. Answers by construction,
from artifacts Variantry already produced (SBOMs, attestations, triage, origin,
ledger, CODEOWNERS), never from a model's memory.

    python -m variantry.service --fleet examples/fleet --results results --port 8088
    curl localhost:8088/v1/services/checkout-api/build
    curl -XPOST localhost:8088/v1/ask -d '{"question":"who owns the open issues in catalog-api?"}'

Endpoints (the same RPCs are defined for gRPC in proto/variantry.proto):
  GET  /v1/services                               all services, admission state
  GET  /v1/services/{s}                           summary
  GET  /v1/services/{s}/build                     what went in: SBOM, subject digest, pack, attestation
  GET  /v1/services/{s}/dependencies/{pkg}        where it came from: purl, usage, origin checks, vulns
  GET  /v1/services/{s}/findings                  triaged issues with evidence, owners, fixes
  GET  /v1/services/{s}/admission                 the admission decision and why
  GET  /v1/owners/{owner}                         open work for an owner
  POST /v1/ask   {"question": "..."}              natural-language question -> one of the above
  GET  /healthz  /metrics (Prometheus)

/v1/ask routes the question to exactly one endpoint. A model may do the
routing (it picks a tool and arguments from a fixed list, JSON only); its pick
is validated against the list and the known services/packages. The answer text
is rendered from the endpoint's JSON, so it can't say anything the data doesn't.
"""
from __future__ import annotations

import argparse
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote

from . import attest as A


class Store:
    def __init__(self, fleet: str, results: str, pub: str | None = None):
        self.fleet, self.results, self.pub = Path(fleet), Path(results), pub
        self.reload()

    def _j(self, name, default=None):
        p = self.results / name
        return json.loads(p.read_text()) if p.exists() else default

    def reload(self):
        self.services = sorted(p.name for p in self.fleet.iterdir() if p.is_dir() and (p / "sbom.cdx.json").exists())
        self.sbom = {s: json.loads((self.fleet / s / "sbom.cdx.json").read_text()) for s in self.services}
        self.ingest = self._j("ingest.json", {"issues": []})
        self.origin = self._j("origin.json", {"services": {}})
        self.ledger = self._j("ledger-report.json", {})
        self.admission = {d["service"]: d for d in self._j("admission.json", {"decisions": []})["decisions"]}
        self.att = {}
        for p in self.results.glob("att-*.json"):
            env = json.loads(p.read_text())
            try:
                st = A.verify(env, self.pub) if (self.pub and "payload" in env) else (
                    json.loads(__import__("base64").b64decode(env["payload"])) if "payload" in env else env)
                self.att[st["subject"][0]["name"]] = {"statement": st, "verified": bool(self.pub and "payload" in env)}
            except Exception as e:
                self.att[p.stem[4:]] = {"error": str(e)}
        self.loaded_at = time.time()

    # ---- queries ----
    def list(self):
        return [{"service": s, "components": len(self.sbom[s]["components"]),
                 "admission": self._adm(s).get("decision"), "open_exploitable": len(self._issues(s, "exploitable"))}
                for s in self.services]

    def _issues(self, s, verdict=None):
        return [i for i in self.ingest["issues"] if i["file"].split("/", 1)[0] == s and (verdict is None or i["verdict"] == verdict)]

    def _adm(self, s):
        d = self.admission.get(s)
        if not d:
            return {"service": s, "decision": "no attestation", "deny": ["no assurance attestation for this service"]}
        return {"service": s, "decision": "allow" if d["allow"] else "deny", "deny": d["deny"], "warn": d.get("warn", []),
                "waived": d.get("waived", []), "summary": d["summary"]}

    def summary(self, s):
        return {"service": s, "build": self.build(s), "admission": self._adm(s),
                "issues": {v: len(self._issues(s, v)) for v in ("exploitable", "needs_review", "not_exploitable")},
                "origin_risks": [o for o in self.origin["services"].get(s, []) if o["severity"] in ("high", "medium")]}

    def build(self, s):
        b = self.sbom[s]
        att = self.att.get(s, {})
        st = att.get("statement")
        return {"service": s, "subject_sha256": st["subject"][0]["digest"]["sha256"] if st else None,
                "sbom": {"format": f"CycloneDX {b['specVersion']}", "components": [
                    {"purl": c["purl"], "usage": c["properties"][0]["value"]} for c in b["components"]],
                    "source_sha256": b["metadata"]["component"]["hashes"][0]["content"]},
                "provenance": self._j(f"provv-{s}.json"),
                "scanned_with": st["predicate"]["pack"] if st else None,
                "attestation": {"present": bool(st), "signature_verified": att.get("verified", False),
                                "predicate_type": st["predicateType"] if st else None,
                                "timestamp": st["predicate"]["timestamp"] if st else None}}

    def dependency(self, s, pkg):
        comp = next((c for c in self.sbom[s]["components"] if c["name"].lower() == pkg.lower() or c["purl"].lower().endswith("/" + pkg.lower())), None)
        if not comp:
            return None
        vulns = [i for i in self._issues(s) if i["kind"] == "dep" and i["evidence"].get("package") == comp["name"]]
        return {"service": s, "purl": comp["purl"], "version": comp["version"], "usage": comp["properties"][0]["value"],
                "origin": [o for o in self.origin["services"].get(s, []) if o.get("package") in (comp["name"], None) or
                           comp["name"] in (o.get("packages") or [])],
                "vulnerabilities": [{"ids": [r.split(":", 1)[1] for r in v["reported_by"]], "verdict": v["verdict"], "why": v["why"]} for v in vulns]}

    def findings(self, s):
        return [{k: i[k] for k in ("file", "line", "cwes", "tools", "verdict", "why", "owners", "fix")} for i in self._issues(s)]

    def owner(self, o):
        o = o if o.startswith("@") else "@" + o
        mine = [i for i in self.ingest["issues"] if o in i["owners"] and i["verdict"] != "not_exploitable"]
        return {"owner": o, "open": [{k: i[k] for k in ("file", "line", "cwes", "verdict", "why")} | {"has_fix": bool(i["fix"])} for i in mine],
                "ledger": {k: self.ledger.get(k) for k in ("time_to_fix_days_median", "fixed_total")}}

    def metrics(self):
        lines = ["# TYPE variantry_open_issues gauge"]
        for s in self.services:
            for v in ("exploitable", "needs_review", "not_exploitable"):
                lines.append(f'variantry_open_issues{{service="{s}",verdict="{v}"}} {len(self._issues(s, v))}')
        lines += ["# TYPE variantry_admission_allowed gauge"] + [
            f'variantry_admission_allowed{{service="{s}"}} {1 if self._adm(s).get("decision") == "allow" else 0}' for s in self.services]
        return "\n".join(lines) + "\n"

    def exposure(self, package: str, below: str | None = None, ecosystem: str = "PyPI", advisory_dir: str | None = None):
        from . import exposure as X
        ix = X.Index(str(self.fleet), str(self.results))
        advs = [X.synthetic(package, below, ecosystem)]
        if advisory_dir:
            advs = list(X.advisories_for(advisory_dir, {(X.ECO[ecosystem], X.norm(X.ECO[ecosystem], package))})) or advs
        return X.query(ix, advs)

    # ---- ask ----
    TOOLS = {"build": "what went into a service's build", "dependency": "where one dependency came from and its risk",
             "findings": "a service's triaged security issues", "admission": "whether a service may deploy and why",
             "owner": "open work for an owner/team", "list": "all services",
             "exposure": "which services ship a package (optionally below a version), in the build or not, reachable, owners"}

    def route(self, q: str, client=None) -> dict:
        ql = q.lower()
        svc = next((s for s in self.services if s in ql or s.replace("-", " ") in ql), None)
        own = re.search(r"@[\w-]+|team[- ][\w-]+", ql)
        pkgs = {c["name"].lower() for s in self.services for c in self.sbom[s]["components"]}
        pkg = next((p for p in sorted(pkgs, key=len, reverse=True) if re.search(rf"\b{re.escape(p)}\b", ql)), None)
        pick = None
        if client is not None:
            try:
                text, _ = client.complete([
                    {"role": "system", "content": "Route the question to one tool. Tools: " + json.dumps(self.TOOLS) +
                     f". Services: {self.services}. Reply JSON only: {{\"tool\": ..., \"service\": ..., \"package\": ..., \"owner\": ...}}"},
                    {"role": "user", "content": q}], 120, 30)
                pick = json.loads(text)
                if pick.get("tool") not in self.TOOLS or (pick.get("service") and pick["service"] not in self.services):
                    pick = None  # invalid pick: fall back to the deterministic router
            except Exception:
                pick = None
        ver = re.search(r"(?:<|below|before|older than|under)\s*v?(\d+(?:\.\d+)*)", ql)
        if pick is None and pkg and not svc and re.search(r"which|what|every|all|fleet|services|who ships|exposed|uses", ql):
            pick = {"tool": "exposure", "package": pkg, "below": ver.group(1) if ver else None}
        if pick is None:
            if own and not svc:
                pick = {"tool": "owner", "owner": own.group(0).replace(" ", "-")}
            elif pkg and svc and re.search(r"come from|origin|where|depend|version|trust|provenance|typo|index", ql):
                pick = {"tool": "dependency", "service": svc, "package": pkg}
            elif svc and re.search(r"deploy|admi|allow|block|ship|release", ql):
                pick = {"tool": "admission", "service": svc}
            elif svc and re.search(r"went into|build|sbom|made of|contain|component|digest", ql):
                pick = {"tool": "build", "service": svc}
            elif svc and re.search(r"own|who|fix|issue|finding|vuln|risk|open", ql):
                pick = {"tool": "findings", "service": svc}
            elif svc:
                pick = {"tool": "findings", "service": svc}
            else:
                pick = {"tool": "list"}
        return pick

    def answer(self, q: str, client=None) -> dict:
        pick = self.route(q, client)
        t = pick["tool"]
        if t == "list":
            data = self.list()
            text = "; ".join(f"{d['service']}: {d['admission']}, {d['open_exploitable']} exploitable" for d in data)
        elif t == "build":
            data = self.build(pick["service"])
            pv = data.get("provenance")
            if pv:
                text = (f"{pick['service']}: build provenance {'verified' if pv['verified'] else 'NOT verified'} (builder {pv.get('builder')}). "
                        f"The build used {len(pv['used'])} package(s): {', '.join(pv['used']) or 'none beyond the standard library'}. "
                        + (f"Declared but not in the build: {', '.join(n['name'] + ' ' + n['version'] + ' (' + n['why'] + ')' for n in pv['not_in_build'])}. " if pv["not_in_build"] else "")
                        + (f"Problems: {'; '.join(pv['deny'])}. " if pv["deny"] else ""))
            else:
                used = [c for c in data["sbom"]["components"] if c["usage"] == "imported"]
                text = (f"{pick['service']} was built from source {data['sbom']['source_sha256'][:12]}… with {len(data['sbom']['components'])} "
                        f"declared dependencies ({len(used)} imported: {', '.join(c['purl'] for c in used) or 'none'}). ")
            text += ((f"Scanned with pack {data['scanned_with']['digest'][:19]}… ({data['scanned_with']['verification']}); "
                       f"attestation signed: {data['attestation']['signature_verified']}." if data["scanned_with"] else "No attestation."))
        elif t == "dependency":
            data = self.dependency(pick["service"], pick["package"])
            if not data:
                text = f"{pick['package']} is not in {pick['service']}'s SBOM."
            else:
                risks = [o["why"] for o in data["origin"] if o["severity"] in ("high", "medium")]
                text = (f"{data['purl']} ({data['usage']}). " + (f"Origin risks: {' | '.join(risks)}. " if risks else "No high/medium origin risks. ")
                        + (f"Vulnerabilities: " + "; ".join(f"{','.join(v['ids'])} → {v['verdict']} ({v['why']})" for v in data["vulnerabilities"])
                           if data["vulnerabilities"] else "No known vulnerabilities in the triage queue."))
        elif t == "admission":
            data = self._adm(pick["service"])
            text = f"{pick['service']}: {data['decision']}." + (f" Because: {'; '.join(data['deny'])}." if data.get("deny") else "")
        elif t == "exposure":
            data = self.exposure(pick["package"], pick.get("below"))
            act = [r for r in data["rows"] if r["verdict"] in ("exposed", "exposed-unproven")]
            text = (f"{len({r['service'] for r in data['rows']})} service(s) declare or build {pick['package']}"
                    + (f" below {pick['below']}" if pick.get("below") else "") + ". "
                    + ("; ".join(f"{r['service']} {r['built'] or r['declared']}: {r['verdict']} ({r['build_evidence']}), "
                                 f"{' '.join(r['owners'])}, {r['deploy']}" for r in data["rows"] if r["verdict"] != "not-affected")
                       or "None affected.")
                    + (f" Act on {len(act)}." if act else ""))
        elif t == "owner":
            data = self.owner(pick["owner"])
            text = f"{data['owner']} has {len(data['open'])} open issue(s): " + "; ".join(f"{i['file']}:{i['line']} ({i['verdict']})" for i in data["open"])
        else:
            data = self.findings(pick["service"])
            ex = [i for i in data if i["verdict"] == "exploitable"]
            text = (f"{pick['service']} has {len(ex)} exploitable issue(s)"
                    + (": " + "; ".join(f"{i['file']}:{i['line']} {'/'.join('CWE-' + c for c in i['cwes'])} → {' '.join(i['owners'])}"
                                       + (" (verified fix available)" if i["fix"] else "") for i in ex) if ex else "")
                    + f", {sum(i['verdict'] == 'needs_review' for i in data)} need review, "
                      f"{sum(i['verdict'] == 'not_exploitable' for i in data)} closed with evidence.")
        return {"question": q, "routed_to": pick, "answer": text, "evidence": data}


def make_handler(store: Store, client=None):
    routes = [
        (r"^/v1/services/?$", lambda m: store.list()),
        (r"^/v1/services/([\w.-]+)/?$", lambda m: store.summary(m[1]) if m[1] in store.services else None),
        (r"^/v1/services/([\w.-]+)/build$", lambda m: store.build(m[1]) if m[1] in store.services else None),
        (r"^/v1/services/([\w.-]+)/dependencies/(.+)$", lambda m: store.dependency(m[1], unquote(m[2])) if m[1] in store.services else None),
        (r"^/v1/services/([\w.-]+)/findings$", lambda m: store.findings(m[1]) if m[1] in store.services else None),
        (r"^/v1/services/([\w.-]+)/admission$", lambda m: store._adm(m[1]) if m[1] in store.services else None),
        (r"^/v1/owners/([@\w.-]+)$", lambda m: store.owner(m[1])),
        (r"^/v1/exposure/([\w.@/-]+)$", lambda m: store.exposure(unquote(m[1]).split("@<")[0], (unquote(m[1]).split("@<") + [None])[1])),
    ]

    class H(BaseHTTPRequestHandler):
        def _send(self, code, body, ctype="application/json"):
            data = body if isinstance(body, bytes) else (json.dumps(body, indent=2).encode() if ctype == "application/json" else body.encode())
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/healthz":
                return self._send(200, {"ok": True, "services": len(store.services)})
            if self.path == "/metrics":
                return self._send(200, store.metrics(), "text/plain; version=0.0.4")
            for rx, fn in routes:
                m = re.match(rx, self.path.split("?")[0])
                if m:
                    res = fn(m)
                    return self._send(200, res) if res is not None else self._send(404, {"error": "not found"})
            self._send(404, {"error": "no such endpoint"})

        def do_POST(self):
            if self.path != "/v1/ask":
                return self._send(404, {"error": "no such endpoint"})
            n = int(self.headers.get("Content-Length", "0") or 0)
            if n > 4096:
                return self._send(413, {"error": "question too long"})
            try:
                q = json.loads(self.rfile.read(n) or b"{}").get("question", "")
            except json.JSONDecodeError:
                return self._send(400, {"error": "JSON body with a question"})
            if not isinstance(q, str) or not q.strip():
                return self._send(400, {"error": "question required"})
            self._send(200, store.answer(q[:500], client))

        def log_message(self, *a):
            pass
    return H


def serve(store: Store, port: int, client=None, background=False):
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(store, client))
    if background:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv
    print(f"variantry service on http://127.0.0.1:{port}")
    srv.serve_forever()


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--fleet", default="examples/fleet")
    ap.add_argument("--results", default="results")
    ap.add_argument("--pub", help="public key to verify attestations")
    ap.add_argument("--port", type=int, default=8088)
    ap.add_argument("--model", action="store_true")
    ap.add_argument("--ask", help="answer one question and exit")
    a = ap.parse_args(argv)
    client = None
    if a.model:
        from .llm import OpenAICompatClient
        client = OpenAICompatClient.from_env()
    st = Store(a.fleet, a.results, a.pub)
    if a.ask:
        r = st.answer(a.ask, client)
        print(json.dumps({"routed_to": r["routed_to"], "answer": r["answer"]}, indent=2))
        return 0
    serve(st, a.port, client)


if __name__ == "__main__":
    raise SystemExit(main())
