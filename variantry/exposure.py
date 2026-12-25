"""Fleet-wide exposure: one question, every service.

"Which services ship pyyaml < 5.4, is it actually in the build, is the vulnerable code
reachable, who owns the fix, and is the service allowed to deploy?"

Joins, per service:
  * what the SBOM declares                       (sbom.cdx.json)
  * what the build actually used                 (build provenance: loaded / linked / read by javac),
                                                 including transitive packages the SBOM never listed
  * whether the vulnerable code is reachable     (call graph from the service's entry points)
  * who owns it                                  (CODEOWNERS)
  * whether it may deploy                        (admission decision over the signed attestation)

Verdicts, most urgent first:
  exposed               affected version in the build and the vulnerable code is reachable
  exposed-unproven      affected version in the build, reachability not established (no symbols,
                        or a language/build we could not analyse)
  present-unreachable   affected version in the build, no path from any entry point to it
  declared-only         the SBOM lists an affected version, the build never used it
  not-affected          version outside the affected ranges
Also flagged: sbom-drift (the declared and built versions disagree on being affected).

Advisories: OSV/GHSA JSON files, or a clone of github/advisory-database for a sweep of
every reviewed advisory against the whole fleet.

    python -m variantry.exposure query --package pyyaml --below 5.4
    python -m variantry.exposure query --advisory GHSA-8q59-q68h-6hv4 --adb advisory-database
    python -m variantry.exposure sweep --adb advisory-database --out results/exposure-sweep.json
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys
import time
from pathlib import Path

from . import owners as O
from . import reach as R
from .versions import cmp, osv_affected

ECO = {"PyPI": "pypi", "Go": "golang", "Maven": "maven"}
SPECIFIC = 8  # derived symbol sets at most this size are specific enough to prove a path
RANK = {"exposed": 0, "exposed-unproven": 1, "present-unreachable": 2, "declared-only": 3, "not-affected": 4}


def norm(eco: str, name: str) -> str:
    if eco == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    if eco == "maven":
        return name.replace(":", "/")
    return name


class Index:
    def __init__(self, fleet: str, results: str):
        self.fleet, self.results = Path(fleet), Path(results)
        self.services = sorted(p.name for p in self.fleet.iterdir() if (p / "sbom.cdx.json").exists())
        self.owner_rules = O.load(str(self.fleet))
        adm = self._j("admission.json", {"decisions": []})["decisions"]
        self.admission = {d["service"]: d for d in adm}
        self.components: dict[str, dict[tuple[str, str], dict]] = {}
        self.prov: dict[str, dict | None] = {}
        self._graphs = {}
        sp = self.results / "symbols.json"
        self.derived = json.loads(sp.read_text())["advisories"] if sp.exists() else {}
        for s in self.services:
            comps = {}
            for c in json.loads((self.fleet / s / "sbom.cdx.json").read_text()).get("components", []):
                m = re.match(r"pkg:(\w+)/(.+?)(?:@(.*))?$", c.get("purl", ""))
                if not m:
                    continue
                eco, name = m.group(1), norm(m.group(1), m.group(2))
                usage = next((p["value"] for p in c.get("properties", []) if p["name"] == "variantry:usage"), "unknown")
                comps[(eco, name)] = {"eco": eco, "name": name, "declared": m.group(3) or "", "built": None,
                                      "in_build": "unknown", "usage": usage, "why": "no build provenance"}
            pv = self._j(f"provv-{s}.json")
            self.prov[s] = pv
            if pv:
                build_ok = not any(d.startswith("build did not complete") for d in pv["deny"])
                eco_default = {"go.mod": "golang", "pom.xml": "maven"}
                lang_eco = next((e for f, e in eco_default.items() if (self.fleet / s / f).exists()), "pypi")
                for u in pv.get("used", []):
                    name, _, ver = u.rpartition("@")
                    key = (lang_eco, norm(lang_eco, name))
                    c = comps.setdefault(key, {"eco": lang_eco, "name": key[1], "declared": None, "built": None,
                                               "in_build": "unknown", "usage": "transitive", "why": ""})
                    c.update(built=ver, in_build="yes", why={"pypi": "loaded by the build", "golang": "linked into the binary",
                                                             "maven": "read by javac"}[lang_eco])
                for n in pv.get("not_in_build", []):
                    eco = n["purl"].split(":", 1)[1].split("/", 1)[0]
                    key = (eco, norm(eco, n["name"]))
                    if key in comps:
                        comps[key].update(in_build="no", why=n.get("why", "not in the build"))
                if build_ok:
                    for c in comps.values():
                        if c["in_build"] == "unknown" and c["usage"] == "imported":
                            c["why"] = "imported lazily; not loaded by the build smoke run"
                else:
                    for c in comps.values():
                        c["why"] = "build did not complete; presence not established"
            self.components[s] = comps

    def _j(self, name, default=None):
        p = self.results / name
        return json.loads(p.read_text()) if p.exists() else default

    def owner(self, s):
        return O.owners_for(self.owner_rules, f"{s}/") or ["(no CODEOWNERS entry)"]

    def deploy(self, s):
        d = self.admission.get(s)
        return "no attestation" if not d else ("admitted" if d["allow"] else "blocked")

    def graph(self, s):
        if s not in self._graphs:
            self._graphs[s] = R.build(str(self.fleet / s))
        return self._graphs[s]

    def packages(self):
        return {(c["eco"], c["name"]) for comps in self.components.values() for c in comps.values()}


def _fixed_after(version: str, aff: dict) -> str | None:
    fixes = [e["fixed"] for r in aff.get("ranges") or [] for e in r.get("events", []) if "fixed" in e]
    later = [f for f in fixes if version and cmp(f, version) is not None and cmp(f, version) > 0]
    later.sort(key=lambda f: [int(x) if x.isdigit() else 0 for x in re.findall(r"\d+", f)])
    return later[0] if later else (fixes[0] if fixes else None)


def _symbols(adv, aff):
    syms = []
    for imp in (aff.get("ecosystem_specific") or {}).get("imports", []) or []:
        syms += [f"{imp['path']}.{s}" for s in imp.get("symbols", [])]
    syms += (adv.get("database_specific") or {}).get("variantry_symbols", [])
    return syms or None


def assess(ix: Index, adv: dict) -> list[dict]:
    rows = []
    for aff in adv.get("affected", []):
        eco = ECO.get(aff["package"].get("ecosystem"))
        if not eco:
            continue
        name = norm(eco, aff["package"]["name"])
        for s in ix.services:
            c = ix.components[s].get((eco, name))
            if not c:
                continue
            ver = c["built"] or c["declared"] or ""
            hit = osv_affected(ver, aff) if ver else None
            dhit = osv_affected(c["declared"], aff) if c["declared"] else None
            drift = c["built"] is not None and c["declared"] and c["built"] != c["declared"] and dhit != hit
            row = {"service": s, "advisory": adv["id"], "aliases": adv.get("aliases", []), "summary": adv.get("summary", ""),
                   "severity": (adv.get("database_specific") or {}).get("severity"),
                   "package": f"pkg:{eco}/{name}", "declared": c["declared"], "built": c["built"], "in_build": c["in_build"],
                   "build_evidence": c["why"], "owners": ix.owner(s), "deploy": ix.deploy(s),
                   "fix_version": _fixed_after(ver, aff), "sbom_drift": bool(drift), "path": None}
            if hit is False:
                row.update(verdict="not-affected", why=f"{ver} is outside the affected range")
            elif c["in_build"] == "no":
                row.update(verdict="declared-only", why=f"SBOM lists {c['declared']}, but it is {c['why']} (VEX: component_not_present)")
            else:
                syms = _symbols(adv, aff)
                dv = ix.derived.get(f"{adv['id']}:{name}") if not syms else None
                if dv and dv.get("symbols") and eco == "pypi" and (ix.fleet / s / "requirements.txt").exists():
                    by_model = dv.get("source", "").startswith("model")
                    narrow = by_model or len(dv["symbols"]) <= SPECIFIC
                    r = R.reachable(ix.graph(s), name, dv["symbols"]) if narrow else None
                    how = (f"symbols derived from the fix commit ({len(dv['changed'])} changed function(s)"
                           + (", narrowed by the model" if by_model else "") + ")")
                    row["derivation"] = {"source": dv.get("source"), "symbols": dv["symbols"][:12], "changed": dv["changed"][:12],
                                         "commit": dv.get("commit"), "model": dv.get("model")}
                    if r is not None and r.status == "affected":
                        p = r.paths[0]
                        chain = f"{p['entry']}: {' → '.join(p['chain'])} → {p['call']} ({p['site']})"
                        if by_model:
                            row.update(verdict="exposed", path=p["chain"] + [p["call"]], why=f"reachable from {chain}; {how}")
                        else:  # a shared helper the fix touched is not proof the entry point is vulnerable
                            row.update(verdict="exposed-unproven", candidate_path=p["chain"] + [p["call"]],
                                       why=f"candidate path from {chain} to code the fix changed; needs the model step to "
                                           f"confirm {p['call']} exposes the bug")
                    elif r is not None:  # derived symbols never prove absence: templates and frameworks call in indirectly
                        row.update(verdict="exposed-unproven",
                                   why=f"no direct call to {', '.join(dv['symbols'][:3])}; may be reached indirectly ({how})")
                    else:
                        row.update(verdict="exposed-unproven",
                                   why=f"fix touches {len(dv['changed'])} function(s) reachable from {len(dv['symbols'])} public APIs: "
                                       f"too broad to prove; the model step narrows it")
                elif eco == "pypi" and syms and (ix.fleet / s / "requirements.txt").exists():
                    r = R.reachable(ix.graph(s), name, syms)
                    if r.status == "affected":
                        p = r.paths[0]
                        row.update(verdict="exposed", path=p["chain"] + [p["call"]],
                                   why=f"reachable from {p['entry']}: {' → '.join(p['chain'])} → {p['call']} ({p['site']})")
                    elif r.status == "not_affected":
                        row.update(verdict="present-unreachable", why=r.detail)
                    else:
                        row.update(verdict="exposed-unproven", why=r.detail)
                else:
                    row.update(verdict="exposed-unproven", why=("in the build; " if c["in_build"] == "yes" else "") +
                               ("the advisory names no vulnerable symbols" if not syms else "reachability not analysed for this ecosystem"))
                if hit is None:
                    row["why"] += f" (version {ver} could not be compared)"
            rows.append(row)
    return rows


def query(ix: Index, advisories: list[dict]) -> dict:
    best: dict[tuple, dict] = {}
    for a in advisories:
        for r in assess(ix, a):  # an advisory can list one package several times (one entry per range)
            k = (r["service"], r["advisory"], r["package"])
            if k not in best or RANK[r["verdict"]] < RANK[best[k]["verdict"]]:
                best[k] = r
    rows = sorted(best.values(), key=lambda r: (RANK[r["verdict"]], {"blocked": 1}.get(r["deploy"], 0), r["service"], r["advisory"]))
    sbom_alerts = [r for r in rows if r["declared"] and r["verdict"] != "not-affected"]  # what an SBOM-only scanner raises
    actionable = [r for r in rows if r["verdict"] in ("exposed", "exposed-unproven")]
    return {"rows": rows, "summary": {v: sum(r["verdict"] == v for r in rows) for v in RANK} |
            {"services_matched": len({r["service"] for r in rows}), "sbom_drift": sum(r["sbom_drift"] for r in rows),
             "transitive_only": sum(1 for r in rows if r["declared"] is None and r["verdict"] != "not-affected"),
             "sbom_scanner_alerts": len(sbom_alerts), "variantry_actionable": len(actionable),
             "actionable_on_admitted_services": sum(1 for r in actionable if r["deploy"] == "admitted"),
             "owners_to_notify": sorted({o for r in actionable for o in r["owners"]})}}


def synthetic(package: str, below: str | None, eco: str = "PyPI") -> dict:
    events = [{"introduced": "0"}] + ([{"fixed": below}] if below else [])
    return {"id": f"QUERY:{package}<{below}" if below else f"QUERY:{package}", "summary": "ad-hoc query",
            "affected": [{"package": {"ecosystem": eco, "name": package}, "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}


def advisories_for(adb: str, pkgs: set[tuple[str, str]]):
    """Stream reviewed advisories from a github/advisory-database clone that touch a fleet package."""
    want = {(e, n) for e, n in pkgs}
    inv = {v: k for k, v in ECO.items()}
    n = 0
    for f in glob.iglob(os.path.join(adb, "advisories/github-reviewed/*/*/*/*.json")):
        n += 1
        try:
            a = json.loads(Path(f).read_text())
        except (OSError, json.JSONDecodeError):
            continue
        if a.get("withdrawn"):
            continue
        if any((ECO.get(x["package"].get("ecosystem")), norm(ECO.get(x["package"].get("ecosystem"), ""), x["package"]["name"])) in want
               for x in a.get("affected", []) if x["package"].get("ecosystem") in ECO):
            yield a
    advisories_for.scanned = n


def main(argv=None):
    ap = argparse.ArgumentParser(prog="variantry exposure")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("query", "sweep"):
        p = sub.add_parser(name)
        p.add_argument("--fleet", default="examples/fleet")
        p.add_argument("--results", default="results")
        p.add_argument("--adb", help="clone of github/advisory-database")
        p.add_argument("--out")
        if name == "query":
            p.add_argument("--package")
            p.add_argument("--ecosystem", default="PyPI", choices=list(ECO))
            p.add_argument("--below", help="affected if version < this")
            p.add_argument("--advisory", nargs="*", default=[], help="advisory ids (with --adb) or OSV JSON files")
    a = ap.parse_args(argv)
    t0 = time.time()
    ix = Index(a.fleet, a.results)
    if a.cmd == "query":
        advs = []
        if a.package:
            advs.append(synthetic(a.package, a.below, a.ecosystem))
        for x in a.advisory:
            if Path(x).exists():
                advs.append(json.loads(Path(x).read_text()))
            elif a.adb:
                hit = glob.glob(os.path.join(a.adb, f"advisories/github-reviewed/*/*/{x}/{x}.json"))
                if hit:
                    advs.append(json.loads(Path(hit[0]).read_text()))
        res = query(ix, advs)
    else:
        advs = list(advisories_for(a.adb, ix.packages()))
        res = query(ix, advs)
        res["summary"] |= {"advisories_in_database": getattr(advisories_for, "scanned", None),
                           "advisories_touching_fleet": len(advs)}
    res["summary"]["seconds"] = round(time.time() - t0, 2)
    res["summary"]["services"] = len(ix.services)
    print(json.dumps(res["summary"], indent=2))
    for r in res["rows"][:12]:
        print(f"  {r['verdict']:<20} {r['service']:<14} {r['package']}@{r['built'] or r['declared']} {r['advisory']}  {', '.join(r['owners'])}  deploy={r['deploy']}")
    if a.out:
        Path(a.out).write_text(json.dumps(res, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
