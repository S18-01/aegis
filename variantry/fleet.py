"""Blast radius: one advisory against every service's SBOM and source.

    python -m variantry.fleet examples/fleet examples/advisories/*.json --vex out/vex.json --out out/fleet.json

For each service: is the package present (SBOM), is the version in range
(OSV), is the vulnerable code reachable (call graph). Produces a prioritised
list and one OpenVEX document for the fleet.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import reach as R
from . import vex as V
from .versions import osv_affected

RANK = {"affected": 0, "under_investigation": 1, "not_affected": 2}


def sbom_components(path: Path) -> dict[str, str]:
    bom = json.loads(path.read_text())
    out = {}
    for c in bom.get("components", []):
        purl = c.get("purl", "")
        if purl.startswith("pkg:pypi/") or not purl:
            out[c["name"].lower().replace("_", "-")] = c.get("version", "")
    return out


def advisory_symbols(adv: dict, aff: dict) -> list[str] | None:
    syms = []
    for imp in (aff.get("ecosystem_specific") or {}).get("imports", []) or []:
        syms += [f"{imp['path']}.{s}" for s in imp.get("symbols", [])]
    syms += (adv.get("database_specific") or {}).get("variantry_symbols", [])
    return syms or None


def assess(fleet_dir: str, advisories: list[dict], client=None):
    rows, statements, log = [], [], []
    services = sorted(p for p in Path(fleet_dir).iterdir() if (p / "sbom.cdx.json").exists())
    graphs = {}
    for adv in advisories:
        for aff in adv.get("affected", []):
            if aff["package"].get("ecosystem") != "PyPI":
                continue
            pkg = aff["package"]["name"].lower().replace("_", "-")
            syms = advisory_symbols(adv, aff)
            for svc in services:
                comps = sbom_components(svc / "sbom.cdx.json")
                if pkg not in comps:
                    continue
                ver = comps[pkg]
                inrange = osv_affected(ver, aff)
                if inrange is False:
                    rows.append({"service": svc.name, "advisory": adv["id"], "package": pkg, "version": ver,
                                 "status": "not_affected", "why": "version outside affected range", "paths": []})
                    statements.append({"vulnerability": {"name": adv["id"]},
                                       "products": [{"@id": f"pkg:generic/{svc.name}",
                                                     "subcomponents": [{"@id": f"pkg:pypi/{pkg}@{ver}"}]}],
                                       "status": "not_affected", "justification": "vulnerable_code_not_present",
                                       "impact_statement": f"{pkg} {ver} is outside the affected range."})
                    continue
                g = graphs.setdefault(svc.name, R.build(str(svc)))
                r = R.reachable(g, pkg, syms)
                if inrange is None and r.status == "not_affected" and r.justification != "vulnerable_code_not_in_execute_path":
                    r = R.Reach("under_investigation", None, [], [], [], f"version {ver} could not be compared")
                statements.append(V.statement(svc.name, pkg, ver, adv, r, syms, client, log))
                rows.append({"service": svc.name, "advisory": adv["id"], "package": pkg, "version": ver,
                             "status": r.status, "why": r.detail, "paths": r.paths, "unreached": r.unreached_calls,
                             "dynamic": [list(x) for x in r.dynamic]})
    rows.sort(key=lambda x: (RANK[x["status"]], x["service"]))
    return rows, V.document(statements), log


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("fleet")
    ap.add_argument("advisories", nargs="+")
    ap.add_argument("--vex")
    ap.add_argument("--out")
    ap.add_argument("--model", action="store_true")
    a = ap.parse_args(argv)
    client = None
    if a.model:
        from .llm import OpenAICompatClient
        client = OpenAICompatClient.from_env()
    advs = [json.loads(Path(p).read_text()) for p in a.advisories]
    rows, doc, log = assess(a.fleet, advs, client)
    for r in rows:
        print(f"{r['status']:20} {r['service']:15} {r['package']} {r['version']:8} {r['why']}")
        for p in r.get("paths", [])[:1]:
            print(f"{'':20} path: {' -> '.join(p['chain'])} -> {p['call']} ({p['site']})")
    if a.vex:
        Path(a.vex).parent.mkdir(parents=True, exist_ok=True)
        Path(a.vex).write_text(json.dumps(doc, indent=2) + "\n")
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(json.dumps({"rows": rows, "vex_drafts": log}, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
