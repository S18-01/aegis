"""Writes examples/scanner-output/{codeql,semgrep,grype}.sarif: findings in each
tool's SARIF shape for the example fleet, plus labels.json (ground truth and why).

These are sample inputs written for the demo; rule ids follow each tool's
naming style. CI replaces them with real CodeQL, Semgrep and Grype runs over
the same fleet (see the `ingest-real` job). Line numbers are looked up from the
source, so the samples can't drift from the code.
"""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FLEET = ROOT / "examples" / "fleet"
OUT = ROOT / "examples" / "scanner-output"


def line_of(rel, needle, nth=0):
    hits = [i + 1 for i, l in enumerate((FLEET / rel).read_text().splitlines()) if needle in l]
    return hits[nth]


def sarif(tool, version, rules, results):
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": tool, "semanticVersion": version, "rules": [
                {"id": rid, "shortDescription": {"text": d}, "properties": {"tags": tags, "security-severity": sev}}
                for rid, (d, tags, sev) in rules.items()]}},
                "results": [{"ruleId": rid, "level": "error", "message": {"text": msg},
                             "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": ln}}}],
                             **({"properties": props} if props else {})}
                            for rid, uri, ln, msg, props in results]}]}


codeql_rules = {
    "py/sql-injection": ("SQL query built from user-controlled sources", ["security", "external/cwe/cwe-089"], "8.8"),
    "py/unsafe-deserialization": ("Deserialization of user-controlled data", ["security", "external/cwe/cwe-502"], "9.8"),
    "go/disabled-certificate-check": ("Disabled TLS certificate check", ["security", "external/cwe/cwe-295"], "7.5"),
    "java/xxe": ("Resolving XML external entity in user-controlled data", ["security", "external/cwe/cwe-611"], "9.1"),
}
codeql = [
    ("py/sql-injection", "catalog-api/app.py", line_of("catalog-api/app.py", "LIKE '%{q}%'"), "This SQL query depends on a user-provided value.", None),
    ("py/sql-injection", "catalog-api/app.py", line_of("catalog-api/app.py", "WHERE id = {item_id}"), "This SQL query depends on a user-provided value.", None),
    ("py/unsafe-deserialization", "checkout-api/checkout/config.py", line_of("checkout-api/checkout/config.py", "yaml.load"), "Unsafe deserialization depends on a user-provided value.", None),
    ("py/unsafe-deserialization", "report-worker/worker.py", line_of("report-worker/worker.py", "yaml.load"), "Unsafe deserialization depends on a user-provided value.", None),
    ("go/disabled-certificate-check", "payments-go/main.go", line_of("payments-go/main.go", "InsecureSkipVerify"), "InsecureSkipVerify should not be used in production code.", None),
    ("java/xxe", "ledger-java/src/Importer.java", line_of("ledger-java/src/Importer.java", "db.parse"), "XML parsing depends on a user-provided value without guarding against external entity expansion.", None),
]
semgrep_rules = {
    "python.lang.security.audit.formatted-sql-query.formatted-sql-query": ("Formatted SQL query", ["CWE-89: SQL Injection"], "7.5"),
    "python.lang.security.deserialization.avoid-pyyaml-load.avoid-pyyaml-load": ("Avoid yaml.load with a non-safe Loader", ["CWE-502: Deserialization of Untrusted Data"], "7.5"),
    "python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-md5": ("MD5 is a weak hash", ["CWE-327: Broken or Risky Cryptographic Algorithm"], "5.0"),
    "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true": ("subprocess with shell=True", ["CWE-78: OS Command Injection"], "7.5"),
    "go.lang.security.audit.crypto.tls.insecure-skip-verify": ("TLS verification disabled", ["CWE-295: Improper Certificate Validation"], "7.5"),
    "java.lang.security.audit.xxe.documentbuilderfactory-disallow-doctype-decl-missing": ("DocumentBuilderFactory without disallow-doctype-decl", ["CWE-611: XXE"], "7.5"),
}
semgrep = [
    ("python.lang.security.audit.formatted-sql-query.formatted-sql-query", "catalog-api/app.py", line_of("catalog-api/app.py", "LIKE '%{q}%'"), "Formatted SQL query", None),
    ("python.lang.security.audit.formatted-sql-query.formatted-sql-query", "catalog-api/app.py", line_of("catalog-api/app.py", "WHERE id = {item_id}"), "Formatted SQL query", None),
    ("python.lang.security.deserialization.avoid-pyyaml-load.avoid-pyyaml-load", "checkout-api/checkout/config.py", line_of("checkout-api/checkout/config.py", "yaml.load"), "yaml.load with FullLoader", None),
    ("python.lang.security.deserialization.avoid-pyyaml-load.avoid-pyyaml-load", "report-worker/worker.py", line_of("report-worker/worker.py", "yaml.load"), "yaml.load with FullLoader", None),
    ("python.lang.security.deserialization.avoid-pyyaml-load.avoid-pyyaml-load", "search-api/api.py", line_of("search-api/api.py", "yaml.load"), "yaml.load with FullLoader", None),
    ("python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-md5", "catalog-api/app.py", line_of("catalog-api/app.py", "hashlib.md5"), "MD5 used", None),
    ("python.lang.security.audit.subprocess-shell-true.subprocess-shell-true", "catalog-api/app.py", line_of("catalog-api/app.py", "shell=True"), "shell=True", None),
    ("go.lang.security.audit.crypto.tls.insecure-skip-verify", "payments-go/main.go", line_of("payments-go/main.go", "InsecureSkipVerify"), "InsecureSkipVerify: true", None),
    ("java.lang.security.audit.xxe.documentbuilderfactory-disallow-doctype-decl-missing", "ledger-java/src/Importer.java", line_of("ledger-java/src/Importer.java", "newInstance"), "DocumentBuilderFactory not hardened", None),
]
VULNS = {"pyyaml": ("CVE-2020-14343", "Arbitrary code execution via FullLoader", "5.4", ["CWE-20"], "9.8"),
         "jinja2": ("CVE-2024-22195", "HTML attribute injection via xmlattr filter", "3.1.3", ["CWE-79"], "5.4"),
         "requests": ("CVE-2024-35195", "verify=False persists across a Session", "2.32.0", ["CWE-670"], "5.6")}
grype_rules, grype = {}, []
for svc in sorted(p.parent.name for p in FLEET.glob("*/sbom.cdx.json")):
    bom = json.loads((FLEET / svc / "sbom.cdx.json").read_text())
    for c in bom["components"]:
        v = VULNS.get(c["name"])
        if not v:
            continue
        from variantry.versions import cmp
        if cmp(c["version"], v[2]) is None or cmp(c["version"], v[2]) >= 0:
            continue
        rid = f"{v[0]}-{c['name']}"
        grype_rules[rid] = (f"{v[0]} {c['name']}: {v[1]}", ["security"] + v[3], v[4])
        grype.append((rid, f"{svc}/sbom.cdx.json", 1, f"{c['name']} {c['version']} is vulnerable to {v[0]}; fixed in {v[2]}",
                      {"package": c["name"], "version": c["version"], "fixed": v[2], "purl": c["purl"]}))

OUT.mkdir(parents=True, exist_ok=True)
(OUT / "codeql.sarif").write_text(json.dumps(sarif("CodeQL", "2.20.0", codeql_rules, codeql), indent=1))
(OUT / "semgrep.sarif").write_text(json.dumps(sarif("Semgrep OSS", "1.101.0", semgrep_rules, semgrep), indent=1))
(OUT / "grype.sarif").write_text(json.dumps(sarif("grype", "0.86.1", grype_rules, grype), indent=1))

L = lambda rel, needle: f"{rel}:{line_of(rel, needle)}"
labels = {
    L("catalog-api/app.py", "LIKE '%{q}%'"): ("exploitable", "query string formatted into SQL from a public route"),
    L("catalog-api/app.py", "WHERE id = {item_id}"): ("not_exploitable", "<int:item_id> route converter: the value is an int"),
    L("catalog-api/app.py", "hashlib.md5"): ("not_exploitable", "MD5 of a response body for an ETag, not a security use"),
    L("catalog-api/app.py", "shell=True"): ("not_exploitable", "constant command in a function nothing calls"),
    L("checkout-api/checkout/config.py", "yaml.load"): ("exploitable", "request body reaches yaml.load with FullLoader"),
    L("report-worker/worker.py", "yaml.load"): ("not_exploitable", "dead legacy function"),
    L("search-api/api.py", "yaml.load"): ("not_exploitable", "loads a file shipped with the service"),
    L("payments-go/main.go", "InsecureSkipVerify"): ("exploitable", "live client from main skips certificate checks"),
    "ledger-java/src/Importer.java:importStatement:CWE-611": ("exploitable", "uploaded XML parsed by an unhardened factory from a @PostMapping"),
    L("catalog-api/app.py", "WHERE id = ?\", (order_id,)"): ("exploitable", "any logged-in user can read any order by id"),
    L("catalog-api/app.py", "def export_orders"): ("exploitable", "admin export with no authentication"),
    "checkout-api:pyyaml": ("exploitable", "imported and the vulnerable loader is reachable"),
    "report-worker:pyyaml": ("not_exploitable", "imported, vulnerable call unreachable"),
    "billing-cron:pyyaml": ("not_exploitable", "declared, never imported"),
    "plugin-host:pyyaml": ("needs_review", "only reachable through importlib plugin loading"),
    "checkout-api:jinja2": ("not_exploitable", "declared, never imported"),
    "report-worker:jinja2": ("not_exploitable", "declared, never imported"),
    "plugin-host:requests": ("not_exploitable", "declared, never imported"),
    "catalog-api:requests": ("not_exploitable", "declared, never imported"),
}
(OUT / "labels.json").write_text(json.dumps({k: {"label": a, "why": b} for k, (a, b) in labels.items()}, indent=1))
print(len(codeql), "codeql", len(semgrep), "semgrep", len(grype), "grype results")
