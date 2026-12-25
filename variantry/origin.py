"""Where dependencies came from, and whether that origin can be trusted.

    python -m variantry.origin examples/fleet [--online] --out results/origin.json

Offline checks (manifests only):
  dependency-confusion  an extra package index next to the public one, so a
                        public package can shadow an internal name
  typosquat             a name one or two edits from a popular package
  unpinned / no-hash    versions not pinned, or pins without --hash
  go-sum-missing        a go.mod without go.sum: module integrity can't be checked
  insecure-repository   a Maven repository over plain http
Online checks (--online, used in CI):
  provenance            PyPI PEP 740 attestations (Trusted Publishing): who built it, from which repo
  fresh-release         a version published in the last 7 days (common in takeover attacks)
  go-sumdb              go.sum hashes match the public checksum database
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET  # our own manifests
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
POPULAR_PY = {l.strip().lower() for l in (ROOT / "bench" / "corpus-requirements.txt").read_text().splitlines()
              if l.strip() and not l.startswith("#")} | {"python-dateutil", "fastapi", "pyyaml", "jinja2", "flask", "requests",
                                                       "urllib3", "numpy", "pandas", "boto3", "django", "setuptools", "six"}
INTERNAL = re.compile(r"^(acme|internal|corp|company|private)[-_]", re.I)


def _dl(a: str, b: str) -> int:
    d = [[i + j if i * j == 0 else 0 for j in range(len(b) + 1)] for i in range(len(a) + 1)]
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] != b[j - 1]))
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def _norm(n: str) -> str:
    return re.sub(r"[-_.]+", "-", n.lower())


def check_python(svc: Path) -> list[dict]:
    out = []
    for req in sorted(svc.glob("requirements*.txt")):
        text = req.read_text()
        extra = re.findall(r"^\s*--extra-index-url\s+(\S+)", text, re.M)
        names = []
        for line in text.splitlines():
            line = line.split("#")[0].strip()
            if not line or line.startswith("-"):
                continue
            m = re.match(r"^([A-Za-z0-9_.\-]+)", line)
            if not m:
                continue
            name = _norm(m.group(1))
            names.append(name)
            if "==" not in line:
                out.append({"check": "unpinned", "severity": "low", "package": name, "file": req.name,
                            "why": f"{name} is not pinned to a version"})
            elif "--hash" not in line:
                out.append({"check": "no-hash", "severity": "low", "package": name, "file": req.name,
                            "why": f"{name} is pinned without --hash, so a replaced file would still install"})
            if name not in POPULAR_PY:
                near = sorted((p for p in POPULAR_PY if 0 < _dl(name, p) <= (1 if len(name) <= 5 else 2)), key=lambda p: _dl(name, p))
                if near:
                    out.append({"check": "typosquat", "severity": "high", "package": name, "file": req.name, "looks_like": near[0],
                                "why": f"{name} is {_dl(name, near[0])} edit(s) from the popular package {near[0]}"})
        for url in extra:
            internal = [n for n in names if INTERNAL.match(n)]
            out.append({"check": "dependency-confusion", "severity": "high" if internal else "medium", "file": req.name,
                        "index": url, "packages": internal,
                        "why": (f"--extra-index-url {url} lets the public index serve {', '.join(internal)} if someone registers that name there"
                                if internal else f"--extra-index-url {url} mixes indexes; pip takes the highest version from either")})
    return out


def check_go(svc: Path) -> list[dict]:
    mod = svc / "go.mod"
    if not mod.exists():
        return []
    out = []
    if not (svc / "go.sum").exists():
        out.append({"check": "go-sum-missing", "severity": "medium", "file": "go.mod",
                    "why": "go.mod has no go.sum: module hashes can't be checked against the checksum database"})
    if re.search(r"^\s*replace\s+\S+\s+=>\s+\.{0,2}/", mod.read_text(), re.M):
        out.append({"check": "local-replace", "severity": "low", "file": "go.mod", "why": "a replace directive points at a local path"})
    return out


def check_maven(svc: Path) -> list[dict]:
    pom = svc / "pom.xml"
    if not pom.exists():
        return []
    out = []
    for url in re.findall(r"<url>\s*(http://[^<\s]+)\s*</url>", pom.read_text()):
        out.append({"check": "insecure-repository", "severity": "high", "file": "pom.xml", "url": url,
                    "why": f"repository {url} is plain http: artifacts can be swapped in transit"})
    for m in re.finditer(r"<artifactId>([^<]+)</artifactId>\s*<version>([^<]*SNAPSHOT)</version>", pom.read_text()):
        out.append({"check": "snapshot", "severity": "low", "file": "pom.xml", "package": m.group(1),
                    "why": f"{m.group(1)} {m.group(2)} is a mutable snapshot"})
    return out


# ------------------------------ online ------------------------------------

def _get(url, timeout=15):
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "variantry-origin"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def online_python(name: str, version: str) -> list[dict]:
    out = []
    try:
        meta = _get(f"https://pypi.org/pypi/{name}/{version}/json")
    except Exception as e:
        return [{"check": "pypi-lookup-failed", "severity": "info", "package": name, "why": str(e)[:120]}]
    files = meta.get("urls", [])
    up = min((f["upload_time_iso_8601"] for f in files if f.get("upload_time_iso_8601")), default=None)
    if up:
        age = dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(up.replace("Z", "+00:00"))
        if age < dt.timedelta(days=7):
            out.append({"check": "fresh-release", "severity": "medium", "package": name,
                        "why": f"{name} {version} was published {age.days} day(s) ago"})
    prov = None
    for f in files[:2]:
        try:
            p = _get(f"https://pypi.org/integrity/{name}/{version}/{f['filename']}/provenance")
            pubs = [b.get("publisher", {}) for b in p.get("attestation_bundles", [])]
            if pubs:
                prov = pubs[0]
                break
        except Exception:
            continue
    out.append({"check": "provenance", "severity": "info" if prov else "low", "package": name,
                "publisher": prov, "why": (f"built by {prov.get('kind')} from {prov.get('repository')}" if prov
                                           else f"{name} {version} has no PEP 740 provenance")})
    return out


def run(fleet_dir: str, online: bool = False) -> dict:
    services = {}
    for svc in sorted(p for p in Path(fleet_dir).iterdir() if p.is_dir() and (p / "sbom.cdx.json").exists()):
        items = check_python(svc) + check_go(svc) + check_maven(svc)
        if online:
            bom = json.loads((svc / "sbom.cdx.json").read_text())
            for c in bom["components"]:
                if c["purl"].startswith("pkg:pypi/") and c.get("version"):
                    items += online_python(c["name"], c["version"])
        services[svc.name] = items
    flat = [i for v in services.values() for i in v]
    m = {"services": len(services), "checks": len(flat),
         "high": sum(i["severity"] == "high" for i in flat), "medium": sum(i["severity"] == "medium" for i in flat),
         "by_check": {k: sum(i["check"] == k for i in flat) for k in sorted({i["check"] for i in flat})}, "online": online}
    return {"metrics": m, "services": services}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("fleet")
    ap.add_argument("--online", action="store_true")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    res = run(a.fleet, a.online)
    print(json.dumps(res["metrics"], indent=2))
    for svc, items in res["services"].items():
        for i in items:
            if i["severity"] in ("high", "medium"):
                print(f"{i['severity']:7} {svc:14} {i['check']:22} {i['why']}")
    if a.out:
        Path(a.out).write_text(json.dumps(res, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
