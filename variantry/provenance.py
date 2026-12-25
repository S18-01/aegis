"""Build provenance: record what actually went into a build, sign it as SLSA v1, verify it.

An SBOM generated from manifests says what a service *declares*. This module traces the
build itself and records what it *used*:

  * Python: the build or smoke command runs with an audit hook (sitecustomize). Every
    module file loaded and every file opened is mapped to its installed distribution,
    and each loaded file is checked against the hash in that distribution's RECORD
    (a file changed after install is reported). Startup hooks (.pth files that run code,
    sitecustomize) are recorded too, since they run in every process.
  * Go: the binary's embedded build info (`go version -m`) lists the exact modules
    and their go.sum hashes that were linked in.
  * Java: `javac -verbose` lists every class file it read; jars are mapped to Maven
    coordinates through META-INF/maven/**/pom.properties and hashed.

The result is an in-toto statement with an SLSA v1 provenance predicate
(https://slsa.dev/provenance/v1), signed as a DSSE envelope. In CI GitHub's
actions/attest-build-provenance also signs keyless provenance for the release
artifact; `verify` here reads either.

`verify` checks the signature, that the subject is this artifact, that the builder and
source are trusted by policy, and compares resolvedDependencies with the SBOM:

  deny  version drift      SBOM says X 1.0, the build used X 2.0
  deny  injected           the build used a package nothing declared depends on
  deny  tampered           a loaded file's hash differs from its package's RECORD
  deny  startup hook       an undeclared .pth / sitecustomize ran code in the build
  warn  undeclared transitive   used, not in the SBOM, but required by a declared dep
  info  not in build       declared, never loaded or linked: evidence for VEX
                           component_not_present

    python -m variantry.provenance build --service examples/fleet/checkout-api --out p.json --key dev.key
    python -m variantry.provenance verify p.json --artifact dist/checkout-api.tar.gz --pub dev.pub \
        --sbom examples/fleet/checkout-api/sbom.cdx.json --policy policy/provenance-policy.json
"""
from __future__ import annotations

import base64
import csv
import datetime as dt
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import uuid
import zipfile
from pathlib import Path

from .attest import PAYLOAD_TYPE, _pae

SLSA = "https://slsa.dev/provenance/v1"
STATEMENT = "https://in-toto.io/Statement/v1"
BUILD_TYPE = "https://github.com/S18-01/variantry/build/traced/v1"
LOCAL_BUILDER = "https://github.com/S18-01/variantry/builders/local-traced@v1"


def _now():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(p) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


# ------------------------------- artifacts --------------------------------

def source_tarball(root: Path, out: Path) -> Path:
    """Reproducible tar.gz of a service's source (fixed mtimes, owners, order)."""
    out.parent.mkdir(parents=True, exist_ok=True)
    files = sorted(p for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts
                   and p.name not in ("sbom.cdx.json",) and p.suffix not in (".pyc",))
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as t:
        for p in files:
            ti = tarfile.TarInfo(f"{root.name}/{p.relative_to(root)}")
            data = p.read_bytes()
            ti.size, ti.mtime, ti.mode, ti.uid, ti.gid, ti.uname, ti.gname = len(data), 0, 0o644, 0, 0, "", ""
            t.addfile(ti, io.BytesIO(data))
    import gzip
    out.write_bytes(gzip.compress(buf.getvalue(), mtime=0))
    return out


# ------------------------------- python -----------------------------------

HOOK = r'''
import sys, os, atexit
_path = os.environ.get("VARIANTRY_TRACE")
_seen = set()
def _hook(ev, args):
    if ev == "open" and args and isinstance(args[0], str):
        _seen.add(args[0])
sys.addaudithook(_hook)
def _dump():
    for m in list(sys.modules.values()):
        f = getattr(m, "__file__", None)
        if f:
            _seen.add(f)
    with open(_path, "w") as fh:
        fh.write("\n".join(sorted(os.path.abspath(p) for p in _seen)))
atexit.register(_dump)
'''


INDEX = r'''
import importlib.metadata as md, json, os, re, site, sys
def norm(n): return re.sub(r"[-_.]+", "-", n).lower()
dists, idx = {}, {}
for d in md.distributions():
    name = norm(d.metadata["Name"] or "")
    if not name or name in dists:
        continue
    base = os.path.realpath(str(d.locate_file("")))
    rec = {}
    for f in d.files or []:
        ap = os.path.realpath(os.path.join(base, str(f)))
        idx[ap] = name
        if f.hash and f.hash.mode == "sha256":
            rec[ap] = f.hash.value
    reqs = [norm(m.group(1)) for r in (d.requires or []) if "extra ==" not in r for m in [re.match(r"\s*([A-Za-z0-9_.\-]+)", r)] if m]
    dists[name] = {"version": d.version, "record": rec, "requires": reqs, "base": base}
sd = list(dict.fromkeys(site.getsitepackages() + ([site.getusersitepackages()] if site.ENABLE_USER_SITE else [])))
print(json.dumps({"dists": dists, "idx": idx, "site_dirs": sd, "version": sys.version.split()[0], "exe": sys.executable}))
'''


def _dist_index(python: str):
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}  # same site setup the build gets
    r = subprocess.run([python, "-c", INDEX], capture_output=True, text=True, check=True, env=env)
    return json.loads(r.stdout)


def _b64(hexd: str) -> str:
    return base64.urlsafe_b64encode(bytes.fromhex(hexd)).decode().rstrip("=")


def _startup_hooks(site_dirs: list[str], idx: dict) -> list[dict]:
    """.pth lines that execute code (start with 'import') and sitecustomize/usercustomize."""
    out = []
    for sd in site_dirs:
        p = Path(sd)
        if not p.is_dir():
            continue
        for f in sorted(p.glob("*.pth")):
            try:
                lines = f.read_text(errors="replace").splitlines()
            except OSError:
                continue
            code = [ln for ln in lines if ln.startswith(("import ", "import\t"))]
            if code:
                rp = os.path.realpath(f)
                out.append({"file": str(f), "kind": "pth", "owner": idx.get(rp), "sha256": sha256_file(f),
                            "code": code[0][:160]})
        for name in ("sitecustomize.py", "usercustomize.py"):
            f = p / name
            if f.exists():
                out.append({"file": str(f), "kind": name[:-3], "owner": idx.get(os.path.realpath(f)),
                            "sha256": sha256_file(f)})
    return out


def hermetic_env(root: Path, work: Path, timeout: int = 600) -> tuple[str | None, list[str]]:
    """Fresh venv with exactly the service's requirements (as a CI build would install them)."""
    venv = work / "venv"
    subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True, capture_output=True)
    py = str(venv / "bin" / "python")
    reqs = sorted(root.glob("requirements*.txt"))
    if reqs:
        r = subprocess.run([py, "-m", "pip", "install", "--no-input", "--disable-pip-version-check", "-q",
                            *[x for q in reqs for x in ("-r", str(q))]], capture_output=True, text=True, timeout=timeout)
        if r.returncode:
            tail = [ln for ln in r.stderr.strip().splitlines() if ln.strip()][-1:]
            return None, ["dependency install failed: " + (tail[0] if tail else "pip error")]
    return py, []


def trace_python(root: Path, cmd: list[str] | None = None, timeout: int = 300, hermetic: bool = False) -> dict:
    t0 = _now()
    with tempfile.TemporaryDirectory() as hd:
        python = sys.executable
        if hermetic:
            python, err = hermetic_env(root, Path(hd))
            if not python:
                return {"lang": "python", "command": ["pip", "install", "-r", "requirements.txt"], "status": "failed",
                        "stderr_tail": err, "deps": [], "startup_hooks": [], "hermetic": True, "started": t0, "finished": _now()}
        ix = _dist_index(python)
        idx, dists = ix["idx"], ix["dists"]
        entry = cmd
        if not entry:
            mains = [p.stem for p in sorted(root.glob("*.py"))]
            mod = next((m for m in ("app", "api", "main", "worker", "host", "cron") if m in mains), mains[0] if mains else None)
            entry = [python, "-c", f"import sys; sys.path.insert(0, '.'); import {mod}"] if mod else [python, "-c", "pass"]
        Path(hd, "sitecustomize.py").write_text(HOOK)
        trace = Path(hd, "trace.txt")
        env = {**os.environ, "VARIANTRY_TRACE": str(trace), "PYTHONPATH": hd, "PYTHONDONTWRITEBYTECODE": "1"}
        r = subprocess.run(entry, cwd=root, env=env, capture_output=True, text=True, timeout=timeout)
        t1 = _now()
        files = trace.read_text().splitlines() if trace.exists() else []
        interp = {"uri": f"pkg:generic/cpython@{ix['version']}", "digest": {"sha256": sha256_file(os.path.realpath(python))}}
        hooks = _startup_hooks(ix["site_dirs"], idx)
        used: dict[str, dict] = {}
        for f in files:
            rp = os.path.realpath(f)
            name = idx.get(rp)
            if not name or not os.path.isfile(rp) or ".dist-info" + os.sep in rp or ".egg-info" + os.sep in rp:
                continue  # reading another package's metadata (entry points, version) is not using its code
            u = used.setdefault(name, {"files": {}, "tampered": []})
            h = sha256_file(rp)
            u["files"][os.path.relpath(rp, dists[name]["base"])] = h
            want = dists[name]["record"].get(rp)
            if want and want != _b64(h):
                u["tampered"].append(os.path.relpath(rp, dists[name]["base"]))
    deps = []
    for name, u in sorted(used.items()):
        hset = hashlib.sha256("".join(f"{k}\0{v}\n" for k, v in sorted(u["files"].items())).encode()).hexdigest()
        deps.append({"uri": f"pkg:pypi/{name}@{dists[name]['version']}", "name": name, "version": dists[name]["version"],
                     "digest": {"sha256": hset},
                     "annotations": {"evidence": "loaded", "files_loaded": len(u["files"]), "tampered_files": u["tampered"],
                                     "requires": dists[name]["requires"]}})
    return {"lang": "python", "command": [Path(entry[0]).name, *entry[1:]], "status": "ok" if r.returncode == 0 else "failed",
            "stderr_tail": r.stderr.strip().splitlines()[-1:] if r.returncode else [], "hermetic": hermetic,
            "interpreter": interp, "startup_hooks": hooks, "deps": deps, "started": t0, "finished": t1}


# --------------------------------- go -------------------------------------

def parse_go_buildinfo(text: str) -> dict:
    info = {"main": None, "deps": [], "go": None, "settings": {}}
    for ln in text.splitlines():
        parts = ln.strip().split("\t")
        if len(parts) == 1 and parts[0].endswith(":") is False and parts[0].startswith("go"):
            continue
        if ln.split(":", 1)[-1].strip().startswith("go1") and info["go"] is None and "\t" not in ln.split(":", 1)[-1]:
            info["go"] = ln.split(":", 1)[-1].strip()
        if parts[0] == "mod":
            info["main"] = {"path": parts[1], "version": parts[2] if len(parts) > 2 else ""}
        elif parts[0] == "dep":
            info["deps"].append({"path": parts[1], "version": parts[2], "sum": parts[3] if len(parts) > 3 else ""})
        elif parts[0] == "=>" and info["deps"]:
            info["deps"][-1]["replaced_by"] = {"path": parts[1], "version": parts[2] if len(parts) > 2 else "",
                                               "sum": parts[3] if len(parts) > 3 else ""}
        elif parts[0] == "build" and len(parts) > 1 and "=" in parts[1]:
            k, v = parts[1].split("=", 1)
            info["settings"][k] = v
    return info


def trace_go(root: Path, out_bin: Path, timeout: int = 600) -> dict:
    out_bin.parent.mkdir(parents=True, exist_ok=True)
    t0 = _now()
    r = subprocess.run(["go", "build", "-trimpath", "-o", str(out_bin), "."], cwd=root, capture_output=True, text=True,
                       timeout=timeout, env={**os.environ, "CGO_ENABLED": "0"})
    t1 = _now()
    if r.returncode:
        return {"lang": "go", "command": ["go", "build", "-trimpath"], "status": "failed",
                "stderr_tail": r.stderr.strip().splitlines()[-1:], "deps": [], "started": t0, "finished": t1}
    bi = parse_go_buildinfo(subprocess.run(["go", "version", "-m", str(out_bin)], capture_output=True, text=True).stdout)
    deps = []
    for d in bi["deps"]:
        eff = d.get("replaced_by") or d
        deps.append({"uri": f"pkg:golang/{d['path']}@{d['version']}", "name": d["path"], "version": d["version"],
                     "digest": {"gomodh1": eff.get("sum", "")},
                     "annotations": {"evidence": "linked", **({"replaced_by": d["replaced_by"]} if "replaced_by" in d else {})}})
    return {"lang": "go", "command": ["go", "build", "-trimpath"], "status": "ok", "artifact": str(out_bin),
            "toolchain": bi["go"], "settings": {k: v for k, v in bi["settings"].items() if k in ("CGO_ENABLED", "GOOS", "GOARCH", "-trimpath", "vcs.revision", "vcs.modified")},
            "deps": deps, "started": t0, "finished": t1}


# -------------------------------- java ------------------------------------

LOADING_RX = re.compile(r"\[loading (?:RegularFileObject\[|ZipFileIndexFileObject\[|)?(.+?\.jar)\(")


def jar_coords(jar: str) -> tuple[str, str] | None:
    try:
        with zipfile.ZipFile(jar) as z:
            for n in z.namelist():
                if n.startswith("META-INF/maven/") and n.endswith("/pom.properties"):
                    props = dict(ln.split("=", 1) for ln in z.read(n).decode().splitlines() if "=" in ln and not ln.startswith("#"))
                    return f"{props['groupId']}/{props['artifactId']}", props["version"]
    except (zipfile.BadZipFile, KeyError, OSError):
        return None
    return None


def parse_javac_verbose(text: str) -> list[str]:
    return sorted({m.group(1) for m in LOADING_RX.finditer(text)})


def trace_java(root: Path, out_jar: Path, classpath: list[str], timeout: int = 600) -> dict:
    srcs = [str(p) for p in sorted(root.rglob("*.java")) if "/test/" not in str(p)]
    with tempfile.TemporaryDirectory() as od:
        t0 = _now()
        classpath = [os.path.abspath(c) for c in classpath]
        cmd = ["javac", "-verbose", "-d", od] + (["-cp", os.pathsep.join(classpath)] if classpath else []) + srcs
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        t1 = _now()
        jars = parse_javac_verbose(r.stderr + r.stdout)
        deps = []
        for j in jars:
            c = jar_coords(j)
            name, ver = c if c else (Path(j).stem, "")
            deps.append({"uri": f"pkg:maven/{name}@{ver}" if c else f"file:{Path(j).name}", "name": name, "version": ver,
                         "digest": {"sha256": sha256_file(j)}, "annotations": {"evidence": "read-by-javac", "jar": Path(j).name}})
        if r.returncode:
            err = [ln.replace(str(root) + os.sep, "") for ln in r.stderr.splitlines() if "error:" in ln][:1]
            return {"lang": "java", "command": ["javac"], "status": "failed", "stderr_tail": err, "deps": deps,
                    "started": t0, "finished": t1}
        out_jar.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(out_jar, "w") as z:
            for p in sorted(Path(od).rglob("*.class")):
                zi = zipfile.ZipInfo(str(p.relative_to(od)), (1980, 1, 1, 0, 0, 0))
                z.writestr(zi, p.read_bytes())
    return {"lang": "java", "command": ["javac"], "status": "ok", "artifact": str(out_jar), "deps": deps,
            "started": t0, "finished": t1}


# ------------------------------ statement ---------------------------------

def _git_source(root: Path):
    try:
        top = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=root, capture_output=True, text=True).stdout.strip()
        rev = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True).stdout.strip()
        dirty = bool(subprocess.run(["git", "status", "--porcelain", "--", "."], cwd=root, capture_output=True, text=True).stdout.strip())
        url = os.environ.get("GITHUB_SERVER_URL", "") and f"{os.environ['GITHUB_SERVER_URL']}/{os.environ.get('GITHUB_REPOSITORY')}"
        return {"uri": f"git+{url or 'file://' + top}@{os.environ.get('GITHUB_REF', 'local')}",
                "digest": {"gitCommit": rev}, "path": os.path.relpath(root, top), "dirty": dirty}
    except OSError:
        return {"uri": "unknown", "digest": {}}


def builder_id() -> str:
    if os.environ.get("GITHUB_ACTIONS") == "true":
        return f"{os.environ['GITHUB_SERVER_URL']}/{os.environ['GITHUB_WORKFLOW_REF']}"
    return LOCAL_BUILDER


def statement(service: str, artifact: Path, tr: dict, root: Path) -> dict:
    deps = [{k: d[k] for k in ("uri", "digest", "annotations")} for d in tr["deps"]]
    if tr.get("interpreter"):
        deps.insert(0, {**tr["interpreter"], "annotations": {"evidence": "interpreter"}})
    return {"_type": STATEMENT,
            "subject": [{"name": artifact.name, "digest": {"sha256": sha256_file(artifact)}}],
            "predicateType": SLSA,
            "predicate": {
                "buildDefinition": {
                    "buildType": BUILD_TYPE,
                    "externalParameters": {"service": service, "source": _git_source(root), "command": tr["command"]},
                    "internalParameters": {"lang": tr["lang"], "tracer": {"python": "audit-hook", "go": "buildinfo",
                                                                           "java": "javac-verbose"}[tr["lang"]],
                                           "status": tr["status"], "stderr_tail": tr.get("stderr_tail", []),
                                           **({"hermetic": tr["hermetic"]} if "hermetic" in tr else {}),
                                           **({"startup_hooks": tr["startup_hooks"]} if "startup_hooks" in tr else {}),
                                           **({"toolchain": tr["toolchain"], "settings": tr["settings"]} if tr.get("toolchain") else {})},
                    "resolvedDependencies": deps},
                "runDetails": {"builder": {"id": builder_id()},
                               "metadata": {"invocationId": os.environ.get("GITHUB_RUN_ID") or str(uuid.uuid4()),
                                            "startedOn": tr["started"], "finishedOn": tr["finished"]}}}}


def sign(stmt: dict, key_path: str) -> dict:
    from cryptography.hazmat.primitives import serialization
    key = serialization.load_pem_private_key(Path(key_path).read_bytes(), None)
    payload = json.dumps(stmt, sort_keys=True, separators=(",", ":")).encode()
    pub = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return {"payloadType": PAYLOAD_TYPE, "payload": base64.b64encode(payload).decode(),
            "signatures": [{"keyid": hashlib.sha256(pub).hexdigest()[:16],
                            "sig": base64.b64encode(key.sign(_pae(PAYLOAD_TYPE, payload))).decode()}]}


def open_envelope(env: dict, pub_path: str | None) -> tuple[dict, str]:
    """Return (statement, how verified). GitHub sigstore bundles are verified by `gh attestation verify`."""
    if "dsseEnvelope" in env:  # sigstore bundle from actions/attest-build-provenance
        env = env["dsseEnvelope"]
        payload = base64.b64decode(env["payload"])
        return json.loads(payload), "sigstore (verified by gh attestation verify)"
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    if env.get("payloadType") != PAYLOAD_TYPE:
        raise ValueError("not an in-toto DSSE envelope")
    payload = base64.b64decode(env["payload"])
    if not pub_path:
        raise ValueError("no public key to verify the envelope")
    pub = serialization.load_pem_public_key(Path(pub_path).read_bytes())
    for s in env.get("signatures", []):
        try:
            pub.verify(base64.b64decode(s["sig"]), _pae(PAYLOAD_TYPE, payload))
            return json.loads(payload), "ed25519"
        except InvalidSignature:
            continue
    raise ValueError("no valid signature")


# -------------------------------- verify ----------------------------------

def _sbom_components(sbom: dict) -> dict[str, tuple[str, str]]:
    return {k: v[:2] for k, v in _sbom_full(sbom).items()}


def _sbom_full(sbom: dict) -> dict[str, tuple[str, str, str]]:
    out = {}
    for c in sbom.get("components", []):
        m = re.match(r"pkg:(\w+)/(.+?)(?:@(.*))?$", c.get("purl", ""))
        if m:
            eco, name, ver = m.group(1), m.group(2), m.group(3) or ""
            usage = next((p["value"] for p in c.get("properties", []) if p["name"] == "variantry:usage"), "unknown")
            out[f"{eco}:{norm(name) if eco == 'pypi' else name}"] = (name, ver, usage)
    return out


def _dep_key(uri: str) -> tuple[str, str, str] | None:
    m = re.match(r"pkg:(\w+)/(.+?)@(.*)$", uri)
    if not m or m.group(1) == "generic":
        return None
    eco, name, ver = m.groups()
    return eco, (norm(name) if eco == "pypi" else name), ver


def verify(env: dict, *, artifact: str | None, pub: str | None, sbom: dict | None, policy: dict) -> dict:
    res = {"verified": False, "deny": [], "warn": [], "info": [], "not_in_build": [], "used": []}
    try:
        stmt, how = open_envelope(env, pub)
    except ValueError as e:
        res["deny"].append(f"provenance signature: {e}")
        return res
    res["signature"] = how
    if stmt.get("predicateType") != SLSA:
        res["deny"].append("not SLSA v1 provenance")
        return res
    p = stmt["predicate"]
    bd, rd = p["buildDefinition"], p["runDetails"]
    res["builder"] = rd["builder"]["id"]
    res["source"] = bd["externalParameters"].get("source", {})
    if artifact and stmt["subject"][0]["digest"]["sha256"] != sha256_file(artifact):
        res["deny"].append("provenance is for a different artifact")
    if not any(re.fullmatch(b, res["builder"]) for b in policy.get("trusted_builders", [])):
        res["deny"].append(f"untrusted builder {res['builder']}")
    src_uri = res["source"].get("uri", "")
    if policy.get("source_uri") and not re.search(policy["source_uri"], src_uri):
        res["deny"].append(f"built from an unexpected source {src_uri}")
    if res["source"].get("dirty") and policy.get("deny_dirty", False):
        res["deny"].append("built from a working tree with uncommitted changes")
    ip = bd.get("internalParameters", {})
    if ip.get("status") != "ok":
        res["deny"].append("build did not complete: " + " ".join(ip.get("stderr_tail", []))[:200])
    deps = bd.get("resolvedDependencies", [])
    used = {}
    for d in deps:
        k = _dep_key(d["uri"])
        if k:
            used[f"{k[0]}:{k[1]}"] = (k[2], d)
    res["used"] = sorted(f"{k.split(':', 1)[1]}@{v[0]}" for k, v in used.items())
    for k, (ver, d) in used.items():
        tam = d.get("annotations", {}).get("tampered_files") or []
        if tam:
            res["deny"].append(f"{k.split(':', 1)[1]}: {len(tam)} loaded file(s) differ from the installed package's RECORD ({tam[0]})")
    allowed_hooks = set(policy.get("allowed_startup_hooks", []))
    for h in ip.get("startup_hooks", []):
        if (h.get("owner") or "") in allowed_hooks:
            continue
        declared = sbom and h.get("owner") and f"pypi:{h['owner']}" in _sbom_components(sbom)
        (res["warn"] if declared else res["deny"]).append(
            f"startup hook {Path(h['file']).name} ({h.get('owner') or 'no owning package'}) runs code in every build process")
    if sbom is not None:
        decl = _sbom_components(sbom)
        req_of = {k: set(d.get("annotations", {}).get("requires", [])) for k, (_, d) in used.items()}
        reach = set()
        frontier = [k for k in used if k in decl]
        while frontier:
            k = frontier.pop()
            if k in reach:
                continue
            reach.add(k)
            eco = k.split(":", 1)[0]
            frontier += [f"{eco}:{r}" for r in req_of.get(k, ()) if f"{eco}:{r}" in used]
        for k, (ver, d) in sorted(used.items()):
            name = k.split(":", 1)[1]
            if k in decl:
                dv = decl[k][1]
                if dv and dv != ver:
                    res["deny"].append(f"version drift: SBOM declares {name} {dv}, the build used {ver}")
            elif k in reach:
                res["warn"].append(f"{name} {ver} used (required by a declared package) but missing from the SBOM")
            else:
                res["deny"].append(f"{name} {ver} was used by the build but nothing declared depends on it")
        full = _sbom_full(sbom)
        for k, (name, dv) in sorted(decl.items()):
            if k in used or ip.get("status") != "ok":  # a failed build proves nothing about absence
                continue
            eco = k.split(":", 1)[0]
            if eco == "golang":
                why = "not linked into the binary"
            elif eco == "maven":
                why = "not on the compile classpath"
            elif full[k][2] == "not-imported":
                why = "never imported in the source and never loaded by the build"
            else:  # imported somewhere but not at import time: a lazy import, not proof of absence
                res["info"].append(f"{name} {dv} is imported lazily (not loaded by the build smoke run); presence not ruled out")
                continue
            res["not_in_build"].append({"name": name, "version": dv, "purl": f"pkg:{eco}/{name}@{dv}", "why": why})
            res["info"].append(f"{name} {dv} is declared but {why}: component_not_present")
    res["verified"] = not res["deny"]
    return res


# --------------------------------- CLI ------------------------------------

def build_service(root: Path, out_dir: Path, classpath: list[str] | None = None, cmd: list[str] | None = None,
                  hermetic: bool = False, blocked: list[str] | None = None):
    name = root.name
    if (root / "go.mod").exists():
        art = out_dir / f"{name}.bin"
        tr = trace_go(root, art)
    elif (root / "pom.xml").exists() or list(root.rglob("*.java")):
        art = out_dir / f"{name}.jar"
        tr = trace_java(root, art, classpath or [])
    else:
        art = source_tarball(root, out_dir / f"{name}.tar.gz")
        if blocked:  # dependency origin failed: don't install packages that may be typosquats or confusion targets
            tr = {"lang": "python", "command": ["pip", "install", "-r", "requirements.txt"], "status": "failed",
                  "stderr_tail": ["build not attempted: dependency origin check failed (" + "; ".join(blocked)[:160] + ")"],
                  "deps": [], "startup_hooks": [], "hermetic": hermetic, "started": _now(), "finished": _now()}
        else:
            tr = trace_python(root, cmd, hermetic=hermetic)
    if not art.exists():  # failed build: provenance still records the attempt, over the source
        art = source_tarball(root, out_dir / f"{name}.src.tar.gz")
    return art, statement(name, art, tr, root)


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(prog="variantry provenance")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--service", required=True)
    b.add_argument("--dist", default="dist")
    b.add_argument("--classpath", nargs="*", default=[])
    b.add_argument("--hermetic", action="store_true", help="Python: build in a fresh venv with exactly the requirements")
    b.add_argument("--origin", help="variantry.origin results: skip installing for services with high-risk origin findings")
    b.add_argument("--key")
    b.add_argument("--out", required=True)
    b.add_argument("command", nargs="*")
    v = sub.add_parser("verify")
    v.add_argument("provenance")
    v.add_argument("--artifact")
    v.add_argument("--pub")
    v.add_argument("--sbom")
    v.add_argument("--policy", default=str(Path(__file__).resolve().parents[1] / "policy" / "provenance-policy.json"))
    v.add_argument("--out")
    a = ap.parse_args(argv)
    if a.cmd == "build":
        root = Path(a.service).resolve()
        blocked = []
        if a.origin:
            blocked = [i["why"] for i in json.loads(Path(a.origin).read_text())["services"].get(root.name, []) if i["severity"] == "high"]
        art, stmt = build_service(root, Path(a.dist), a.classpath, a.command or None, a.hermetic, blocked)
        env = sign(stmt, a.key) if a.key else {"payloadType": PAYLOAD_TYPE, "payload": base64.b64encode(json.dumps(stmt).encode()).decode(), "signatures": []}
        Path(a.out).write_text(json.dumps(env, indent=2) + "\n")
        print(json.dumps({"artifact": str(art), "sha256": stmt["subject"][0]["digest"]["sha256"],
                          "status": stmt["predicate"]["buildDefinition"]["internalParameters"]["status"],
                          "dependencies": len(stmt["predicate"]["buildDefinition"]["resolvedDependencies"])}))
        return 0
    res = verify(json.loads(Path(a.provenance).read_text()), artifact=a.artifact, pub=a.pub,
                 sbom=json.loads(Path(a.sbom).read_text()) if a.sbom else None, policy=json.loads(Path(a.policy).read_text()))
    print(json.dumps(res, indent=2))
    if a.out:
        Path(a.out).write_text(json.dumps(res, indent=2) + "\n")
    return 0 if res["verified"] else 2


if __name__ == "__main__":
    sys.exit(main())
