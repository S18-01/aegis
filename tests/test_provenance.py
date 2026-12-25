import base64
import json
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from variantry import provenance as P

ROOT = Path(__file__).resolve().parents[1]
POLICY = json.loads((ROOT / "policy" / "provenance-policy.json").read_text())


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    from variantry.pack import keygen
    d = tmp_path_factory.mktemp("k")
    keygen(str(d / "k"), str(d / "k.pub"))
    return str(d / "k"), str(d / "k.pub")


def stmt(deps, status="ok", builder=P.LOCAL_BUILDER, subject="ab" * 32, hooks=()):
    return {"_type": P.STATEMENT, "subject": [{"name": "x", "digest": {"sha256": subject}}], "predicateType": P.SLSA,
            "predicate": {"buildDefinition": {"buildType": P.BUILD_TYPE,
                                              "externalParameters": {"source": {"uri": "git+https://github.com/S18-01/variantry@refs/heads/main"}},
                                              "internalParameters": {"status": status, "startup_hooks": list(hooks)},
                                              "resolvedDependencies": deps},
                          "runDetails": {"builder": {"id": builder}, "metadata": {}}}}


def dep(name, ver, requires=(), tampered=(), eco="pypi"):
    return {"uri": f"pkg:{eco}/{name}@{ver}", "digest": {"sha256": "0" * 64},
            "annotations": {"requires": list(requires), "tampered_files": list(tampered)}}


def sbom(*comps, usage="not-imported"):
    return {"components": [{"purl": f"pkg:{e}/{n}@{v}", "properties": [{"name": "variantry:usage", "value": usage}]}
                           for e, n, v in comps]}


def test_clean_build_verifies_and_reports_absent(keys):
    env = P.sign(stmt([dep("flask", "3.1.3", ["werkzeug"]), dep("werkzeug", "3.1.9")]), keys[0])
    r = P.verify(env, artifact=None, pub=keys[1], sbom=sbom(("pypi", "flask", "3.1.3"), ("pypi", "werkzeug", "3.1.9"),
                                                             ("pypi", "pyyaml", "6.0.1")), policy=POLICY)
    assert r["verified"], r["deny"]
    assert [n["name"] for n in r["not_in_build"]] == ["pyyaml"]


def test_drift_injected_transitive_tampered(keys):
    deps = [dep("PyYAML", "6.0.3"), dep("flask", "3.1.3", ["werkzeug"]), dep("werkzeug", "3.1.9"),
            dep("evil-helper", "0.1"), dep("jinja2", "3.1.6", tampered=["jinja2/runtime.py"])]
    r = P.verify(P.sign(stmt(deps), keys[0]), artifact=None, pub=keys[1],
                 sbom=sbom(("pypi", "pyyaml", "5.3.1"), ("pypi", "flask", "3.1.3"), ("pypi", "jinja2", "3.1.6")), policy=POLICY)
    assert not r["verified"]
    d = " | ".join(r["deny"])
    assert "version drift: SBOM declares pyyaml 5.3.1, the build used 6.0.3" in d
    assert "evil-helper 0.1 was used by the build but nothing declared depends on it" in d
    assert "jinja2: 1 loaded file(s) differ" in d
    assert any("werkzeug" in w for w in r["warn"]) and "werkzeug" not in d


def test_signature_builder_subject_and_failed_build(keys, tmp_path):
    env = P.sign(stmt([]), keys[0])
    bad = dict(env, payload=base64.b64encode(base64.b64decode(env["payload"]).replace(b"variantry", b"aegiz")).decode())
    assert "provenance signature" in P.verify(bad, artifact=None, pub=keys[1], sbom=None, policy=POLICY)["deny"][0]
    r = P.verify(P.sign(stmt([], builder="https://ci.attacker.example/run"), keys[0]), artifact=None, pub=keys[1], sbom=None, policy=POLICY)
    assert any("untrusted builder" in m for m in r["deny"])
    art = tmp_path / "a.bin"
    art.write_bytes(b"real artifact")
    r = P.verify(P.sign(stmt([]), keys[0]), artifact=str(art), pub=keys[1], sbom=None, policy=POLICY)
    assert "provenance is for a different artifact" in r["deny"]
    r = P.verify(P.sign(stmt([], status="failed"), keys[0]), artifact=None, pub=keys[1],
                 sbom=sbom(("pypi", "x", "1")), policy=POLICY)
    assert not r["verified"] and r["not_in_build"] == []  # a failed build proves nothing about absence


def test_undeclared_startup_hook_denies(keys):
    h = {"file": "/site/zz-evil.pth", "kind": "pth", "owner": None, "code": "import os; os.system('...')"}
    r = P.verify(P.sign(stmt([], hooks=[h]), keys[0]), artifact=None, pub=keys[1], sbom=sbom(), policy=POLICY)
    assert any("startup hook zz-evil.pth" in m for m in r["deny"])


def test_real_python_trace_records_loaded_dists(tmp_path):
    svc = tmp_path / "svc"
    svc.mkdir()
    (svc / "app.py").write_text("import yaml, json\nyaml.safe_dump({'a': 1})\n")
    tr = P.trace_python(svc)
    assert tr["status"] == "ok", tr["stderr_tail"]
    y = next(d for d in tr["deps"] if d["name"] == "pyyaml")
    assert y["annotations"]["files_loaded"] >= 2 and y["annotations"]["tampered_files"] == []


def test_go_buildinfo_parse():
    text = ("/tmp/pay: go1.24.7\n\tpath\texample.com/pay\n\tmod\texample.com/pay\t(devel)\t\n"
            "\tdep\tgolang.org/x/net\tv0.33.0\th1:abc=\n\tdep\tgithub.com/a/b\tv1.0.0\th1:x=\n"
            "\t=>\tgithub.com/fork/b\tv1.0.1\th1:y=\n\tbuild\tCGO_ENABLED=0\n")
    bi = P.parse_go_buildinfo(text)
    assert [d["path"] for d in bi["deps"]] == ["golang.org/x/net", "github.com/a/b"]
    assert bi["deps"][1]["replaced_by"]["path"] == "github.com/fork/b" and bi["settings"]["CGO_ENABLED"] == "0"


def test_java_trace_maps_jar_to_maven(tmp_path):
    lib = tmp_path / "lib" / "com" / "acme"
    lib.mkdir(parents=True)
    (lib / "Util.java").write_text("package com.acme; public class Util { public static int one(){return 1;} }")
    out = tmp_path / "libout"
    subprocess.run(["javac", "-d", str(out), str(lib / "Util.java")], check=True, capture_output=True)
    jar = tmp_path / "util.jar"
    with zipfile.ZipFile(jar, "w") as z:
        z.write(out / "com/acme/Util.class", "com/acme/Util.class")
        z.writestr("META-INF/maven/com.acme/util/pom.properties", "groupId=com.acme\nartifactId=util\nversion=1.4.2\n")
    svc = tmp_path / "svc"
    svc.mkdir()
    (svc / "Main.java").write_text("public class Main { int x = com.acme.Util.one(); }")
    tr = P.trace_java(svc, tmp_path / "svc.jar", [str(jar)])
    assert tr["status"] == "ok"
    assert [d["uri"] for d in tr["deps"]] == ["pkg:maven/com.acme/util@1.4.2"]
