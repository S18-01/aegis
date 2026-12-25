"""Broken access control: IDOR and missing authentication on routes.

Scanners that track tainted data miss these. Nothing malicious flows; what's
missing is a check. Variantry reads each route handler and asks three questions:

  1. Does the route take an object identifier from the URL?
     Flask <int:order_id>, FastAPI {order_id}, Spring @PathVariable
  2. Does the handler fetch, change or delete an object with it?
     SQL with the id as a parameter, ORM get/filter/find_by_id, repository findById/deleteById
  3. Is the object checked against the caller?
     the query also filters by the current user, an explicit owner comparison,
     @PreAuthorize/@PostAuthorize/@Secured, or a Principal used in the lookup

  id from URL + object access + no ownership check   -> IDOR (CWE-639)
  sensitive route (admin/internal/export/...) + no authentication -> missing authn (CWE-306)

Heuristic by design, and stated as such; findings carry the evidence that drove them.
"""
from __future__ import annotations

import ast
import json
import os
import re
import sys
from pathlib import Path

from .detector import dotted
from .facts import facts_for_files

AUTH_DECORATORS = re.compile(r"login_required|auth|requires|permission|jwt_required|roles_required|admin_required|protected", re.I)
USER_REFS = re.compile(r"current_user|g\.user|request\.user|user_id|owner|principal|get_current_user|session\[.user", re.I)
SENSITIVE = re.compile(r"/(admin|internal|manage|export|debug|ops|metrics/raw|users/all)\b", re.I)
OBJ_METHODS = {"get", "get_or_404", "first_or_404", "filter_by", "filter", "find_one", "find_by_id", "get_object_or_404",
               "execute", "query", "delete", "update"}
OWNED = re.compile(r"order|invoice|user|account|document|\bdocs?\b|message|payment|profile|address|card|file|statement|ticket|cart|wallet|subscription", re.I)
JAVA_OBJ = re.compile(r"\.(findById|getById|getReferenceById|findOne|deleteById|getOne|load|get|find)$")


def _route_info(fn) -> tuple[str | None, list[str], list[str]]:
    path, params, decos = None, [], []
    for d in fn.decorator_list:
        name = dotted(d.func if isinstance(d, ast.Call) else d) or ""
        decos.append(name)
        if isinstance(d, ast.Call) and re.search(r"\.(route|get|post|put|patch|delete|api_route)$", name) and d.args \
                and isinstance(d.args[0], ast.Constant) and isinstance(d.args[0].value, str):
            path = d.args[0].value
            params = re.findall(r"<(?:\w+:)?(\w+)>", path) + re.findall(r"\{(\w+)(?::[^}]*)?\}", path)
    return path, params, decos


def _uses(node, names: set) -> bool:
    return any(isinstance(n, ast.Name) and n.id in names for n in ast.walk(node))


def python_routes(src: str, file: str) -> list[dict]:
    tree = ast.parse(src)
    out = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        path, params, decos = _route_info(fn)
        if path is None:
            continue
        body_src = ast.get_source_segment(src, fn) or ""
        authed = any(AUTH_DECORATORS.search(d) for d in decos) or bool(re.search(r"Depends\(\s*(get_current_user|current_user|auth)", body_src)) \
            or bool(re.search(r"abort\(\s*40[13]\s*\)", body_src))
        ids = set(params)
        # also names derived from the id
        changed = True
        while changed:
            changed = False
            for n in ast.walk(fn):
                if isinstance(n, ast.Assign) and _uses(n.value, ids):
                    for t in n.targets:
                        for x in ast.walk(t):
                            if isinstance(x, ast.Name) and x.id not in ids:
                                ids.add(x.id); changed = True
        access = []
        for n in ast.walk(fn):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in OBJ_METHODS \
                    and (any(_uses(a, set(params)) for a in n.args) or any(_uses(k.value, set(params)) for k in n.keywords)):
                access.append((n.lineno, ast.get_source_segment(src, n)[:120]))
        owner_checked = False
        for n in ast.walk(fn):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in OBJ_METHODS:
                seg = ast.get_source_segment(src, n) or ""
                if USER_REFS.search(seg):
                    owner_checked = True
            if isinstance(n, ast.Compare) and USER_REFS.search(ast.get_source_segment(src, n) or ""):
                owner_checked = True
        out.append({"lang": "python", "file": file, "line": fn.lineno, "handler": fn.name, "route": path, "id_params": params,
                    "authenticated": authed, "object_access": access, "ownership_check": owner_checked})
    return out


def java_routes(paths: list[str]) -> list[dict]:
    out = []
    facts = facts_for_files(paths, "java")
    for p, fs in facts.items():
        defs = [f for f in fs if "def" in f]
        calls = [f for f in fs if "callee" in f]
        for d in defs:
            if not d.get("route") and not any(a.endswith("Mapping") for a in d.get("annotations", [])):
                continue
            ids = [x["name"] for x in d.get("params", []) if "PathVariable" in x.get("annotations", [])]
            principal = [x["name"] for x in d.get("params", []) if x["type"] in ("Principal", "Authentication")
                         or "AuthenticationPrincipal" in x.get("annotations", [])]
            mine = [c for c in calls if c.get("func") == d["def"]]
            access = [(c["line"], c["snippet"]) for c in mine if JAVA_OBJ.search(c["callee"])
                      and any(a.get("name") in ids or (a.get("tainted") and ids) for a in c.get("args", []))]
            anns = set(d.get("annotations", []))
            owner = bool(anns & {"PreAuthorize", "PostAuthorize", "Secured", "RolesAllowed"}) or any(
                any(a.get("name") in principal for a in c.get("args", [])) or "SecurityContextHolder" in c["callee"]
                or (principal and any(pn in c.get("snippet", "") for pn in principal)) for c in mine)
            authed = owner or bool(principal) or bool(anns & {"PreAuthorize", "Secured", "RolesAllowed"})
            out.append({"lang": "java", "file": p, "line": d["line"], "handler": d["def"], "route": d.get("route", ""),
                        "id_params": ids, "authenticated": authed, "object_access": access, "ownership_check": owner})
    return out


def findings(routes: list[dict]) -> list[dict]:
    out = []
    for r in routes:
        owned_hint = r["authenticated"] or OWNED.search((r["route"] or "") + " " + " ".join(a[1] for a in r["object_access"]))
        if r["id_params"] and r["object_access"] and not r["ownership_check"] and owned_hint:
            out.append({**r, "kind": "idor", "cwe": "CWE-639", "line": r["object_access"][0][0],
                        "why": f"{r['route']} loads an object by {', '.join(r['id_params'])} from the URL and never checks it belongs to the caller"
                               + ("" if r["authenticated"] else "; the route is also unauthenticated")})
        elif SENSITIVE.search(r["route"] or "") and not r["authenticated"]:
            out.append({**r, "kind": "missing_authn", "cwe": "CWE-306",
                        "why": f"{r['route']} is a sensitive route with no authentication"})
    return out


def scan(root: str) -> list[dict]:
    routes, java = [], []
    for dp, dn, fn in os.walk(root):
        dn[:] = sorted(d for d in dn if d not in (".git", "__pycache__", "node_modules", "vendor"))
        for f in sorted(fn):
            p = os.path.join(dp, f)
            if f.endswith(".py"):
                try:
                    routes += python_routes(Path(p).read_text(), os.path.relpath(p, root))
                except SyntaxError:
                    pass
            elif f.endswith(".java"):
                java.append(p)
    for r in java_routes(java):
        r["file"] = os.path.relpath(r["file"], root)
        routes.append(r)
    return findings(routes)


def to_sarif(fs: list[dict]) -> dict:
    rules = {"variantry/idor": ("Object fetched by URL id without an ownership check", "CWE-639"),
             "variantry/missing-authn": ("Sensitive route without authentication", "CWE-306")}
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "variantry-authz", "rules": [
        {"id": k, "shortDescription": {"text": v[0]}, "properties": {"tags": ["security", f"external/cwe/{v[1].lower()}"], "security-severity": "8.1"}}
        for k, v in rules.items()]}}, "results": [
        {"ruleId": "variantry/idor" if f["kind"] == "idor" else "variantry/missing-authn", "message": {"text": f["why"]},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file"]}, "region": {"startLine": f["line"]}}}]} for f in fs]}]}


def evaluate(cases_dir: str) -> dict:
    import tempfile
    rows = []
    for p in sorted(Path(cases_dir).glob("*.json")):
        c = json.loads(p.read_text())
        with tempfile.TemporaryDirectory() as d:
            for rel, src in c["files"].items():
                Path(d, rel).parent.mkdir(parents=True, exist_ok=True)
                Path(d, rel).write_text(src)
            got = {(f["handler"].split(".")[-1], f["kind"]) for f in scan(d)}
        want = {(h, k) for h, k in c["expect"]}
        rows.append({"id": c["id"], "want": sorted(want), "got": sorted(got), "ok": got == want,
                     "tp": len(got & want), "fp": len(got - want), "fn": len(want - got), "why": c["why"]})
    tp, fp, fn = (sum(r[k] for r in rows) for k in ("tp", "fp", "fn"))
    return {"metrics": {"cases": len(rows), "exact": sum(r["ok"] for r in rows), "tp": tp, "fp": fp, "fn": fn,
                        "precision": round(tp / max(1, tp + fp), 4), "recall": round(tp / max(1, tp + fn), 4)}, "rows": rows}


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("target", nargs="?")
    ap.add_argument("--eval")
    ap.add_argument("--sarif")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    if a.eval:
        res = evaluate(a.eval)
        print(json.dumps(res["metrics"], indent=2))
        for r in res["rows"]:
            print(("ok   " if r["ok"] else "MISS ") + f"{r['id']:28} want={r['want']} got={r['got']}")
    else:
        res = {"findings": scan(a.target)}
        for f in res["findings"]:
            print(f"{f['kind']:14} {f['file']}:{f['line']}  {f['why']}")
        if a.sarif:
            Path(a.sarif).write_text(json.dumps(to_sarif(res["findings"]), indent=1))
    if a.out:
        Path(a.out).write_text(json.dumps(res, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
