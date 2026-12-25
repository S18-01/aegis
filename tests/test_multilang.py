import json
import shutil
from pathlib import Path

import pytest

from variantry.codeql import compile_rule
from variantry.match import match
from variantry.metamorphic import TRANSFORMS
from variantry.pipeline import derive

ROOT = Path(__file__).resolve().parent.parent
need_go = pytest.mark.skipif(not shutil.which("go"), reason="go toolchain")
need_java = pytest.mark.skipif(not shutil.which("javac"), reason="jdk")


def case(cid):
    return json.loads((ROOT / "bench" / "cases" / f"{cid}.json").read_text())


@need_go
def test_go_struct_literal_and_import_alias():
    d = {"call": "crypto/tls.Config{}", "kwargs": {"InsecureSkipVerify": {"equals": True}}, "lang": "go"}
    src = 'package p\nimport t "crypto/tls"\nfunc f() { _ = &t.Config{InsecureSkipVerify: true} }\n'
    assert len(match(d, src, "go")) == 1
    assert not match(d, src.replace("true", "false"), "go")


@need_go
def test_go_constant_propagation_and_typed_receivers():
    d = {"call": "os/exec.Command", "args": {"0": {"constant_in": ["sh"]}}, "lang": "go"}
    assert match(d, 'package p\nimport "os/exec"\nconst s = "sh"\nfunc f(c string) { exec.Command(s, "-c", c) }\n', "go")
    q = {"call": "database/sql.DB.Query", "args": {"0": {"formatted": True}}, "lang": "go"}
    assert match(q, 'package p\nimport ("database/sql"; "fmt")\nfunc f(db *sql.DB, n string) { db.Query(fmt.Sprintf("x %s", n)) }\n', "go")


@need_java
def test_java_lifecycle_condition():
    d = {"call": "javax.xml.parsers.DocumentBuilderFactory.newInstance", "after": {"missing_call": ".setFeature"}, "lang": "java"}
    c = case("java-xxe")
    assert match(d, c["pre"], "java") and not match(d, c["post"], "java")


@need_java
def test_java_wildcard_imports_resolve_against_jdk():
    d = {"call": "java.sql.Statement.executeQuery", "args": {"0": {"formatted": True}}, "lang": "java"}
    src = "import java.sql.*;\nclass A { void f(Statement s, String x) throws Exception { s.executeQuery(\"a\" + x); } }\n"
    assert match(d, src, "java")


@need_go
@need_java
@pytest.mark.parametrize("cid", ["go-tls-insecure", "go-sql-sprintf", "java-xxe", "java-deserialization", "java-weak-digest"])
def test_baseline_derives_rules_in_go_and_java(cid):
    c = case(cid)
    d = derive(cid, c["pre"], c["post"], None, lang=c["lang"])
    assert d.rules and all(r["lang"] == c["lang"] for r in d.rules)


@pytest.mark.parametrize("lang", ["python", "go", "java"])
def test_codeql_compiles_every_condition_kind(lang):
    dets = {
        "python": [{"id": "A", "call": "yaml.load", "kwargs": {"Loader": {"not_in": ["yaml.SafeLoader"]}}},
                   {"id": "B", "call": ".execute", "args": {"0": {"formatted": True}}},
                   {"id": "C", "call": "tarfile.open().extractall", "kwargs": {"filter": {"missing": True}}}],
        "go": [{"id": "D", "call": "crypto/tls.Config{}", "kwargs": {"MinVersion": {"in": ["crypto/tls.VersionTLS10"]}}, "lang": "go"},
               {"id": "E", "call": "os/exec.Command", "args": {"0": {"constant_in": ["sh"]}}, "lang": "go"}],
        "java": [{"id": "F", "call": "java.io.ObjectInputStream.<init>", "after": {"missing_call": ".setObjectInputFilter"}, "lang": "java"},
                 {"id": "G", "call": "java.security.MessageDigest.getInstance", "args": {"0": {"constant_in": ["MD5"]}}, "lang": "java"}],
    }[lang]
    for d in dets:
        got_lang, q = compile_rule(d)
        assert got_lang == lang and "@kind problem" in q and "select" in q and "none()" not in q.split("where", 1)[1].split("select")[0].replace("none() //", "")


def test_metamorphic_transforms_preserve_python_semantics():
    import ast
    src = case("subprocess-shell")["pre"]
    for name, fn in TRANSFORMS["python"].items():
        out = fn(src)
        ast.parse(out)
        d = {"call": "subprocess.run", "kwargs": {"shell": {"equals": True}}}
        assert bool(match(d, src)) == bool(match(d, out)), name
