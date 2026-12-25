"""Triage other scanners' findings so people see only what needs a person.

    python -m variantry.ingest examples/fleet examples/scanner-output/*.sarif \\
        --labels examples/scanner-output/labels.json --out results/ingest.json

Takes SARIF from any tool (CodeQL / GHAS, Semgrep, Grype, Variantry itself):
  1. normalize: tool, rule, CWE, file/line or package, severity
  2. dedupe across tools: same file + enclosing function + CWE is one issue;
     same service + package + vulnerability is one issue
  3. gather evidence, deterministically:
       code findings     call path from a real entry point (Python, Go, Java),
                         which arguments carry outside data, neutralizers on the
                         path (int route converters, typed parameters)
       dependency findings  SBOM usage (imported or not), advisory symbols and
                         reachability of the vulnerable calls
  4. decide: exploitable | not_exploitable (closed, with evidence) | needs_review
     and route to the owner from CODEOWNERS, with a fix-forward patch if one verifies

The rule it holds itself to: never close a real vulnerability. Ground-truth
labels, when given, measure exactly that (wrong_closures must be 0).
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
from collections import defaultdict
from pathlib import Path

from . import owners as OWN
from . import reach as R
from . import reach_facts as RF
from .agent import Finding as AFinding, static_facts

DATA_CWES = {"89", "78", "77", "94", "95", "502", "22", "23", "79", "918", "943", "90", "117", "20"}
CONFIG_CWES = {"295", "297", "326", "611", "400", "489", "16", "319", "1004", "614"}
CRYPTO_CWES = {"327", "328", "916", "330", "338", "759"}
AUTHZ_CWES = {"639", "306", "862", "863", "285", "284"}
SECRETISH = re.compile(r"pass|pwd|token|secret|key|cred|session|otp", re.I)


def _cwes(rule: dict | None, result: dict) -> list[str]:
    tags = (rule or {}).get("properties", {}).get("tags", []) + result.get("properties", {}).get("tags", [])
    out = []
    for t in tags:
        m = re.search(r"cwe[-/:\s]*0*(\d+)", t, re.I)
        if m:
            out.append(m.group(1))
    return out


def _fleet_relative(path: str) -> str:
    """Real scanners report paths from the repo root (examples/fleet/svc/app.py) or the runner's
    absolute checkout path; findings are keyed by <service>/<file> relative to the fleet root."""
    m = re.search(r"(?:^|/)examples/fleet/(.+)$", path)
    return m.group(1) if m else path


def load_sarif(paths: list[str]) -> list[dict]:
    out = []
    for p in paths:
        doc = json.loads(Path(p).read_text())
        for run in doc.get("runs", []):
            drv = run["tool"]["driver"]
            rules = {r["id"]: r for r in drv.get("rules", [])}
            for res in run.get("results", []):
                loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
                uri = loc.get("artifactLocation", {}).get("uri", "")
                rule = rules.get(res.get("ruleId"))
                sev = (rule or {}).get("properties", {}).get("security-severity")
                props = res.get("properties", {})
                out.append({"tool": drv.get("name", "?"), "rule": res.get("ruleId"), "cwes": _cwes(rule, res),
                            "file": _fleet_relative(re.sub(r"^(file://)?/?", "", uri)), "line": loc.get("region", {}).get("startLine", 0),
                            "message": res.get("message", {}).get("text", ""), "severity": float(sev) if sev else None,
                            "package": props.get("package"), "version": props.get("version"), "fixed": props.get("fixed")})
    return out


# ------------------------------ evidence ----------------------------------

def _py_func_and_route(src: str, line: int):
    tree = ast.parse(src)
    best = None
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.lineno <= line <= (n.end_lineno or n.lineno):
            if best is None or n.lineno > best.lineno:
                best = n
    if not best:
        return None, {}
    typed = {}
    for d in best.decorator_list:
        if isinstance(d, ast.Call) and d.args and isinstance(d.args[0], ast.Constant) and isinstance(d.args[0].value, str):
            for conv, name in re.findall(r"<(\w+):(\w+)>", d.args[0].value):
                typed[name] = conv  # Flask/Werkzeug converters
    for a in best.args.args:  # FastAPI / typed handlers
        if isinstance(a.annotation, ast.Name) and a.annotation.id in ("int", "float", "bool", "UUID"):
            typed[a.arg] = a.annotation.id
    return best.name, typed


NEUTRAL_TYPES = {"int", "float", "uuid", "UUID", "bool"}


def code_evidence(fleet: Path, f: dict) -> dict:
    parts = f["file"].split("/", 1)
    svc, rel = parts[0], parts[1] if len(parts) > 1 else parts[0]
    sdir = fleet / svc
    ext = os.path.splitext(rel)[1]
    ev = {"service": svc, "file_in_service": rel}
    if ext == ".py":
        src = (sdir / rel).read_text()
        fx = static_facts(AFinding(str(sdir), rel, f["line"], f["rule"]))
        fn, typed = _py_func_and_route(src, f["line"])
        # all calls on the line, not just the first
        from .detector import parse
        pm = parse(src, rel)
        tainted_names = set()
        for node in pm.calls:
            if node.lineno == f["line"]:
                tn = pm.tainted.get(id(node), set())
                for a in list(node.args) + [k.value for k in node.keywords]:
                    tainted_names |= {x.id for x in ast.walk(a) if isinstance(x, ast.Name)} & tn
        ev.update(func=fn, path=fx.path, dynamic=[list(d) for d in fx.dynamic[:3]],
                  tainted=sorted(tainted_names), neutralized=sorted(n for n in tainted_names if typed.get(n) in NEUTRAL_TYPES),
                  typed_params=typed, args_text=" ".join(sorted(tainted_names)))
    elif ext in (".go", ".java"):
        lang = "go" if ext == ".go" else "java"
        g = RF.build(str(sdir), lang)
        r = RF.finding(g, rel, f["line"])
        ev.update(func=r.get("func"), path=r.get("path"), dynamic=[list(d) for d in r.get("dynamic", [])[:3]],
                  tainted=RF.tainted_at(g, rel, f["line"]), neutralized=[], status=r["status"])
    else:
        ev.update(func=None, path=None, dynamic=[], tainted=[], neutralized=[])
    return ev


def decide_code(f: dict, ev: dict) -> tuple[str, str]:
    cw = set(f["cwes"])
    if ev.get("path") is None:
        if ev.get("dynamic"):
            return "needs_review", "no static path, but dynamic dispatch is reachable"
        return "not_exploitable", f"no entry point reaches {ev.get('func') or 'the call'}"
    route = f"reachable: {' -> '.join(ev['path'])}"
    if cw & CONFIG_CWES:
        return "exploitable", f"{route}; the insecure configuration is live"
    if cw & AUTHZ_CWES:
        return "exploitable", f"{route}; the missing check is on a live route"
    if cw & CRYPTO_CWES:
        if SECRETISH.search(ev.get("args_text", "") + " " + (ev.get("func") or "")):
            return "exploitable", f"{route}; weak crypto applied to secret-looking data"
        return "needs_review", f"{route}; weak algorithm, but nothing shows it protects a secret"
    if cw & DATA_CWES or not cw:
        t = set(ev.get("tainted") or [])
        if not t and ev.get("file_in_service", "").endswith(".py"):
            return "not_exploitable", f"{route}; no outside data reaches the call"
        if t and set(ev.get("neutralized") or []) == t:
            return "not_exploitable", f"{route}; input is typed by the route ({', '.join(f'{n}:{ev['typed_params'][n]}' for n in sorted(t))})"
        if t or not ev.get("file_in_service", "").endswith(".py"):
            return "exploitable", f"{route}; outside data reaches the call ({', '.join(map(str, sorted(t)))})" if t else f"{route}"
    return "needs_review", route


def dependency_evidence(fleet: Path, f: dict, advisories: list[dict], fleet_rows: list[dict]) -> tuple[str, str, dict]:
    svc = f["file"].split("/", 1)[0]
    bom_p = fleet / svc / "sbom.cdx.json"
    usage = "unknown"
    if bom_p.exists():
        for c in json.loads(bom_p.read_text())["components"]:
            if c["name"] == f["package"]:
                usage = next((p["value"] for p in c.get("properties", []) if p["name"] == "variantry:usage"), "unknown")
    ev = {"service": svc, "package": f["package"], "version": f["version"], "usage": usage, "fixed": f.get("fixed")}
    if usage == "not-imported":
        return "not_exploitable", f"{f['package']} is declared but never imported by {svc}", ev
    row = next((r for r in fleet_rows if r["service"] == svc and r["package"] == f["package"]), None)
    if row:
        ev["reach"] = row["status"]
        ev["path"] = (row.get("paths") or [{}])[0].get("chain")
        if row["status"] == "affected":
            p = row["paths"][0]
            return "exploitable", f"vulnerable call reachable: {' -> '.join(p['chain'])} -> {p['call']}", ev
        if row["status"] == "not_affected":
            return "not_exploitable", row["why"], ev
        return "needs_review", row["why"], ev
    return "needs_review", f"{f['package']} is imported; the advisory names no functions to check", ev


# -------------------------------- run -------------------------------------

def run(fleet_dir: str, sarif_paths: list[str], advisories: list[dict] | None = None, labels: dict | None = None,
        autofix_path: str | None = None) -> dict:
    from . import fleet as FL
    fleet = Path(fleet_dir)
    raw = load_sarif(sarif_paths)
    fleet_rows = FL.assess(fleet_dir, advisories or [])[0] if advisories else []
    owners = OWN.load(fleet_dir)
    patches = {}
    if autofix_path and Path(autofix_path).exists():
        for p in json.loads(Path(autofix_path).read_text())["patches"]:
            if p["status"] == "verified":
                patches[(p["file"], p["line"])] = p
    groups: dict = defaultdict(list)
    evid: dict = {}
    for f in raw:
        if f["package"]:
            key = ("dep", f["file"].split("/", 1)[0], f["package"], f["rule"].split("-" + f["package"])[0])
        else:
            ev = code_evidence(fleet, f)
            fam = sorted(f["cwes"])[0] if f["cwes"] else f["rule"]
            key = ("code", f["file"], ev.get("func") or f["line"], fam)
            evid.setdefault(key, ev)
        groups[key].append(f)
    issues = []
    for key, fs in groups.items():
        f = max(fs, key=lambda x: x["severity"] or 0)
        if key[0] == "dep":
            verdict, why, ev = dependency_evidence(fleet, f, advisories or [], fleet_rows)
            label_key = f"{key[1]}:{key[2]}"
        else:
            # Prefer the location that carries data evidence (e.g. CodeQL's sink over Semgrep's factory line)
            best_ev, best_f = evid[key], f
            for g in fs:
                e = code_evidence(fleet, g)
                if e.get("tainted") and not best_ev.get("tainted"):
                    best_ev, best_f = e, g
            ev = best_ev
            verdict, why = decide_code(best_f, ev)
            label_key = f"{f['file']}:{f['line']}"
            for g in fs:
                if f"{g['file']}:{g['line']}" in (labels or {}):
                    label_key = f"{g['file']}:{g['line']}"
            if ev.get("func") and f"{f['file']}:{ev['func'].split('.')[-1]}:CWE-{key[3]}" in (labels or {}):
                label_key = f"{f['file']}:{ev['func'].split('.')[-1]}:CWE-{key[3]}"
        fix = next((patches[(g["file"], g["line"])] for g in fs if (g["file"], g["line"]) in patches), None)
        issue = {"key": "|".join(map(str, key)), "kind": key[0], "file": f["file"], "line": f["line"],
                 "cwes": sorted({c for g in fs for c in g["cwes"]}), "reported_by": sorted({f"{g['tool']}:{g['rule']}" for g in fs}),
                 "tools": sorted({g["tool"] for g in fs}), "severity": f["severity"], "message": f["message"],
                 "verdict": verdict, "why": why, "evidence": ev,
                 "owners": OWN.owners_for(owners, f["file"]) if key[0] == "code" else OWN.owners_for(owners, f["file"]),
                 "fix": {"label": fix["label"], "diff": fix["diff"]} if fix else None}
        if labels and label_key in labels:
            issue["label"] = labels[label_key]["label"]
            issue["label_why"] = labels[label_key]["why"]
        issues.append(issue)
    order = {"exploitable": 0, "needs_review": 1, "not_exploitable": 2}
    issues.sort(key=lambda i: (order[i["verdict"]], -(i["severity"] or 0)))
    n_raw, n = len(raw), len(issues)
    closed = sum(i["verdict"] == "not_exploitable" for i in issues)
    review = sum(i["verdict"] == "needs_review" for i in issues)
    m = {"raw_findings": n_raw, "tools": sorted({f["tool"] for f in raw}), "unique_issues": n,
         "duplicates_merged": n_raw - n, "exploitable": sum(i["verdict"] == "exploitable" for i in issues),
         "closed_with_evidence": closed, "needs_review": review,
         "human_triage_reduction": round(1 - review / max(1, n_raw), 4),
         "with_verified_fix": sum(1 for i in issues if i["fix"]),
         "owners_routed": sum(1 for i in issues if i["owners"])}
    lab = [i for i in issues if "label" in i]
    if lab:
        m.update({"labeled": len(lab), "correct": sum(i["verdict"] == i["label"] for i in lab),
                  "accuracy": round(sum(i["verdict"] == i["label"] for i in lab) / len(lab), 4),
                  "wrong_closures": sum(1 for i in lab if i["verdict"] == "not_exploitable" and i["label"] != "not_exploitable"),
                  "missed_exploitable": sum(1 for i in lab if i["label"] == "exploitable" and i["verdict"] != "exploitable"),
                  "abstained": sum(1 for i in lab if i["verdict"] == "needs_review" and i["label"] != "needs_review")})
    return {"metrics": m, "issues": issues}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("fleet")
    ap.add_argument("sarif", nargs="+")
    ap.add_argument("--advisories", nargs="*", default=None)
    ap.add_argument("--labels")
    ap.add_argument("--autofix")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    root = Path(__file__).resolve().parent.parent
    advs = [json.loads(Path(p).read_text()) for p in (a.advisories if a.advisories is not None
                                                      else sorted(str(p) for p in (root / "examples/advisories").glob("*.json")))]
    res = run(a.fleet, a.sarif, advs, json.loads(Path(a.labels).read_text()) if a.labels else None, a.autofix)
    print(json.dumps(res["metrics"], indent=2))
    for i in res["issues"]:
        lab = f" [label: {i['label']}{' ✓' if i['label'] == i['verdict'] else ' ✗'}]" if "label" in i else ""
        print(f"{i['verdict']:16} {i['file']}:{i['line']:<4} {'+'.join(i['tools']):28} {' '.join(i['owners'])}  {i['why'][:90]}{lab}")
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(json.dumps(res, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
