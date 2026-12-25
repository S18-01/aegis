"""Know what goes into it: CycloneDX SBOMs from manifests, with usage evidence.

    python -m variantry.sbom examples/fleet/checkout-api --name checkout-api --out sbom.cdx.json

Reads requirements*.txt / pyproject.toml (PyPI), go.mod (Go) and pom.xml
(Maven). Each component gets a purl and an `variantry:usage` property from the
source itself:
  imported      the code imports it        (it's attack surface)
  not-imported  declared but never imported (a candidate to drop)
  unknown       can't tell statically (Maven coordinates don't map to packages)
The SBOM's digest goes into the assurance attestation, so what was scanned and
what was shipped are bound together.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import sys
import uuid
import xml.etree.ElementTree as ET  # parses our own manifests, not untrusted XML
from pathlib import Path

IMPORT_NAME = {"pyyaml": "yaml", "pillow": "PIL", "pyjwt": "jwt", "beautifulsoup4": "bs4", "python-dateutil": "dateutil",
               "scikit-learn": "sklearn", "opencv-python": "cv2", "psycopg2-binary": "psycopg2", "protobuf": "google"}


def _py_reqs(root: Path):
    out = {}
    for p in sorted(root.glob("requirements*.txt")):
        for line in p.read_text().splitlines():
            line = line.split("#")[0].strip()
            m = re.match(r"^([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]*\])?\s*==\s*([^\s;]+)", line)
            if m:
                out[m.group(1).lower()] = m.group(2)
            elif re.match(r"^[A-Za-z0-9_.\-]+", line):
                out[re.match(r"^[A-Za-z0-9_.\-]+", line).group(0).lower()] = ""
    return out


def _go_mod(root: Path):
    p = root / "go.mod"
    if not p.exists():
        return {}
    out = {}
    for m in re.finditer(r"^\s*(?:require\s+)?([\w./\-]+\.[\w./\-]+)\s+(v[\w.\-+]+)", p.read_text(), re.M):
        out[m.group(1)] = m.group(2)
    return out


def _pom(root: Path):
    p = root / "pom.xml"
    if not p.exists():
        return {}
    t = ET.parse(p).getroot()
    ns = {"m": t.tag.split("}")[0][1:]} if t.tag.startswith("{") else {}
    q = lambda e, n: e.find(f"m:{n}", ns) if ns else e.find(n)
    out = {}
    for d in t.iter(f"{{{ns['m']}}}dependency" if ns else "dependency"):
        g, a, v = q(d, "groupId"), q(d, "artifactId"), q(d, "version")
        if g is not None and a is not None:
            out[f"{g.text}/{a.text}"] = v.text if v is not None else ""
    return out


def _py_imports(root: Path) -> set[str]:
    names = set()
    for p in root.rglob("*.py"):
        try:
            tree = ast.parse(p.read_text())
        except SyntaxError:
            continue
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                names |= {a.name.split(".")[0] for a in n.names}
            elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
                names.add(n.module.split(".")[0])
    return names


def _go_imports(root: Path) -> set[str]:
    out = set()
    for p in root.rglob("*.go"):
        src = p.read_text()
        for blk in re.findall(r"import\s*\(([^)]*)\)", src, re.S) + re.findall(r'import\s+(?:\w+\s+)?("[^"]+")', src):
            out |= set(re.findall(r'"([^"]+)"', blk))
    return out


def build(root: str, name: str) -> dict:
    r = Path(root)
    comps = []
    py, go, mvn = _py_reqs(r), _go_mod(r), _pom(r)
    pyi = _py_imports(r) if py else set()
    goi = _go_imports(r) if go else set()
    for n, v in sorted(py.items()):
        used = "imported" if IMPORT_NAME.get(n, n.replace("-", "_")) in pyi else "not-imported"
        comps.append(("pypi", n, v, used))
    for n, v in sorted(go.items()):
        used = "imported" if any(i == n or i.startswith(n + "/") for i in goi) else "not-imported"
        comps.append(("golang", n, v, used))
    for n, v in sorted(mvn.items()):
        comps.append(("maven", n, v, "unknown"))
    files = sorted(p for p in r.rglob("*") if p.is_file() and p.name != "sbom.cdx.json" and "__pycache__" not in p.parts)
    h = hashlib.sha256()
    for p in files:
        h.update(str(p.relative_to(r)).encode() + b"\0" + hashlib.sha256(p.read_bytes()).digest())
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.5",
           "serialNumber": "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, name + h.hexdigest())), "version": 1,
           "metadata": {"tools": {"components": [{"type": "application", "name": "variantry", "version": "0.3.0"}]},
                        "component": {"type": "application", "name": name,
                                      "hashes": [{"alg": "SHA-256", "content": h.hexdigest()}]}},
           "components": [{"type": "library", "name": n, "version": v, "purl": f"pkg:{eco}/{n}@{v}" if v else f"pkg:{eco}/{n}",
                           "properties": [{"name": "variantry:usage", "value": used}]} for eco, n, v, used in comps]}
    return bom


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("--name")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    bom = build(a.root, a.name or Path(a.root).name)
    text = json.dumps(bom, indent=2) + "\n"
    if a.out:
        Path(a.out).write_text(text)
    for c in bom["components"]:
        print(f"{c['purl']:55} {c['properties'][0]['value']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
