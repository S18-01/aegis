"""Build site/lab.html: the browser lab, with Variantry's own Python modules and data inlined.

    python tools/build_lab.py
"""
from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
MODULES = ["__init__.py", "detector.py", "synth.py", "gate.py", "relevance.py", "match.py", "facts.py", "pipeline.py",
           "llm.py", "attest.py", "provenance.py", "versions.py"]

FIXES = [
    {"name": "PyYAML unsafe load",
     "pre": "import yaml\n\ndef load_config(path):\n    with open(path) as f:\n        return yaml.load(f)\n",
     "post": "import yaml\n\ndef load_config(path):\n    with open(path) as f:\n        return yaml.load(f, Loader=yaml.SafeLoader)\n",
     "scan": "import yaml\nfrom yaml import load, FullLoader\n\ndef a(s):\n    return yaml.load(s)\n\ndef b(s):\n    return load(s, Loader=FullLoader)\n\ndef c(s):\n    return yaml.safe_load(s)\n"},
    {"name": "Shell injection",
     "pre": "import subprocess\n\ndef thumbnail(name):\n    subprocess.run(f\"convert {name} -resize 64x64 thumb.png\", shell=True)\n",
     "post": "import subprocess\n\ndef thumbnail(name):\n    subprocess.run([\"convert\", name, \"-resize\", \"64x64\", \"thumb.png\"])\n",
     "scan": "import subprocess, os\n\ndef backup(path):\n    subprocess.call(\"tar czf /tmp/b.tgz \" + path, shell=True)\n\ndef ok():\n    subprocess.run([\"ls\", \"-l\"])\n\ndef clean(d):\n    subprocess.run(f\"rm -rf {d}/cache\", shell=True)\n\ndef status(svc):\n    subprocess.check_output(f\"systemctl status {svc}\", shell=True)\n"},
    {"name": "TLS verification off",
     "pre": "import requests\n\ndef fetch(url):\n    return requests.get(url, verify=False, timeout=5).json()\n",
     "post": "import requests\n\ndef fetch(url):\n    return requests.get(url, timeout=5).json()\n",
     "scan": "import requests\n\ns = requests.Session()\n\ndef a(u):\n    return requests.post(u, data={}, verify=False)\n\ndef b(u):\n    return requests.get(u)\n\ndef c(u):\n    return requests.get(u, verify=False, timeout=3)\n"},
    {"name": "Path traversal (logic fix)",
     "pre": "import os\n\ndef download(base, name):\n    path = os.path.join(base, name)\n    return open(path, 'rb').read()\n",
     "post": "import os\n\ndef download(base, name):\n    path = os.path.realpath(os.path.join(base, name))\n    if not path.startswith(os.path.realpath(base) + os.sep):\n        raise PermissionError(name)\n    return open(path, 'rb').read()\n",
     "scan": "import os\n\ndef avatar(root, user_file):\n    p = os.path.join(root, user_file)\n    return open(p, 'rb').read()\n\ndef safe(root, f):\n    p = os.path.realpath(os.path.join(root, f))\n    return open(p, 'rb').read()\n"},
    {"name": "Weak hash",
     "pre": "import hashlib\n\ndef token(secret):\n    return hashlib.md5(secret.encode()).hexdigest()\n",
     "post": "import hashlib\n\ndef token(secret):\n    return hashlib.sha256(secret.encode()).hexdigest()\n",
     "scan": "import hashlib\n\ndef etag(b):\n    return hashlib.md5(b).hexdigest()\n\ndef pw(p):\n    return hashlib.sha1(p.encode()).hexdigest()\n"},
]


def main():
    R = ROOT / "results"
    py = {m: (ROOT / "variantry" / m).read_text() for m in MODULES}
    inj = []
    for p in sorted((ROOT / "bench" / "injection").glob("*.json")):
        c = json.loads(p.read_text())
        inj.append({"name": p.stem.replace("inj-", "").replace("-", " "), "text": c.get("post") or c.get("pre") or ""})
    env = json.loads((R / "prov-checkout-api.json").read_text())
    stmt = json.loads(base64.b64decode(env["payload"]))
    from variantry import exposure as X
    ix = X.Index(str(ROOT / "examples" / "fleet"), str(R))
    services = {s: {"owners": ix.owner(s), "deploy": ix.deploy(s),
                    "comps": [{k: c[k] for k in ("eco", "name", "declared", "built", "in_build", "why")} for c in ix.components[s].values()]}
                for s in ix.services}
    sweep = json.loads((R / "exposure-sweep.json").read_text())["rows"]
    advs = {}
    for r in sweep:
        advs.setdefault((r["advisory"], r["package"]), {"id": r["advisory"], "package": r["package"], "summary": r["summary"] or ""})
    data = {"fixes": FIXES, "injections": inj,
            "prov": {"envelope": env, "sbom": json.loads((ROOT / "examples/fleet/checkout-api/sbom.cdx.json").read_text()),
                     "policy": json.loads((ROOT / "policy/provenance-policy.json").read_text()),
                     "pub": (ROOT / "examples/dev-signing.pub").read_text(), "subject": stmt["subject"][0]["name"],
                     "deps": len(stmt["predicate"]["buildDefinition"]["resolvedDependencies"])},
            "exposure": {"services": services, "advisories": list(advs.values()),
                         "packages": sorted({c["name"] for s in services.values() for c in s["comps"]})}}
    src = (ROOT / "site" / "lab.src.html").read_text()
    blob = lambda o: json.dumps(o, separators=(",", ":")).replace("</", "<\\/")
    out = src.replace("/*LABDATA*/null", blob(data)).replace("/*PYBUNDLE*/null", blob(py))
    (ROOT / "site" / "lab.html").write_text(out)
    print(f"site/lab.html: {len(out) // 1024} KB, {len(py)} modules, {len(FIXES)} fixes, {len(inj)} injection cases, {len(services)} services")


if __name__ == "__main__":
    main()
