import json
import shutil
from pathlib import Path

import pytest

from variantry import autofix, reach_facts as RF, sbom

ROOT = Path(__file__).resolve().parent.parent
FLEET = ROOT / "examples" / "fleet"
need_go = pytest.mark.skipif(not shutil.which("go"), reason="go")
need_java = pytest.mark.skipif(not shutil.which("javac"), reason="jdk")


@need_go
def test_go_reachability_from_main_and_handlers(tmp_path):
    g = RF.build(str(FLEET / "payments-go"), "go")
    assert RF.finding(g, "main.go", 10)["path"] == ["main.main", "main.processorClient"]
    (tmp_path / "m.go").write_text('package main\nimport ("net/http"; "crypto/tls")\n'
                                   'func h(w http.ResponseWriter, r *http.Request) { _ = &tls.Config{InsecureSkipVerify: true} }\n'
                                   'func dead() { _ = &tls.Config{InsecureSkipVerify: true} }\n'
                                   'func main() { http.HandleFunc("/", h) }\n')
    g = RF.build(str(tmp_path), "go")
    assert RF.finding(g, "m.go", 3)["status"] == "reachable" and "handler" in RF.finding(g, "m.go", 3)["entry"]
    assert RF.finding(g, "m.go", 4)["status"] == "unreachable"


@need_java
def test_java_reachability_via_annotation_and_field_types():
    g = RF.build(str(FLEET / "ledger-java"), "java")
    r = RF.finding(g, "src/Importer.java", 8)
    assert r["status"] == "reachable" and r["path"] == ["StatementController.upload", "Importer.importStatement"]
    assert "PostMapping" in r["entry"] and not r["dynamic"]


@need_java
def test_java_reflection_makes_it_unknown(tmp_path):
    (tmp_path / "A.java").write_text(
        "import java.security.MessageDigest;\nclass A {\n  public static void main(String[] a) throws Exception {\n"
        "    Class.forName(a[0]).getMethod(\"x\").invoke(null);\n  }\n"
        "  void h() throws Exception { MessageDigest.getInstance(\"MD5\"); }\n}\n")
    g = RF.build(str(tmp_path), "java")
    assert RF.finding(g, "A.java", 6)["status"] == "unknown"


def _pack():
    return json.loads((ROOT / "results" / "pack.json").read_text())


@pytest.mark.skipif(not (ROOT / "results" / "pack.json").exists(), reason="pack")
def test_autofix_replays_fix_and_verifies(tmp_path):
    pack = _pack()
    rule = next(r for r in pack["rules"] if r["id"] == "VRY-yaml-load-B2")
    p = tmp_path / "x.py"
    p.write_text("import yaml as y\n\ndef f(s):\n    return y.load(s, Loader=y.FullLoader)\n")
    out = autofix.fix_one(p, "x.py", 4, rule, pack)
    assert out["status"] == "verified" and "Loader=y.SafeLoader" in out["diff"]
    p.write_text("import yaml\n\ndef f(s):\n    return yaml.load(s)\n")
    out = autofix.fix_one(p, "x.py", 4, rule, pack)
    assert out["status"] == "verified" and "yaml.load(s, Loader=yaml.SafeLoader)" in out["diff"]


@need_java
@pytest.mark.skipif(not (ROOT / "results" / "pack.json").exists(), reason="pack")
def test_autofix_java_lifecycle_inserts_hardening_call(tmp_path):
    pack = _pack()
    rule = next(r for r in pack["rules"] if r["id"] == "VRY-java-xxe-B1")
    p = tmp_path / "P.java"
    p.write_text("import javax.xml.parsers.DocumentBuilderFactory;\nclass P {\n  Object f(java.io.InputStream in) throws Exception {\n"
                 "    DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\n    return f.newDocumentBuilder().parse(in);\n  }\n}\n")
    out = autofix.fix_one(p, "P.java", 4, rule, pack)
    assert out["status"] == "verified" and "f.setFeature(" in out["diff"]


def test_sbom_usage_evidence():
    bom = sbom.build(str(FLEET / "checkout-api"), "checkout-api")
    use = {c["name"]: c["properties"][0]["value"] for c in bom["components"]}
    assert use == {"flask": "imported", "jinja2": "not-imported", "pyyaml": "imported"}
    assert bom["metadata"]["component"]["hashes"][0]["alg"] == "SHA-256"
