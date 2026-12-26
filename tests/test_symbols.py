import json
import textwrap
from pathlib import Path

from variantry import symbols as S
from variantry.detector import match_source
from variantry.synth import guard_candidates


def _pkg(tmp_path):
    root = tmp_path / "src" / "minyaml"
    root.mkdir(parents=True)
    (root / "__init__.py").write_text("from .api import load, safe_load, dump\n")
    (root / "api.py").write_text(textwrap.dedent("""
        from .constructor import FullConstructor, SafeConstructor
        def load(s):
            return FullConstructor().construct(s)
        def safe_load(s):
            return SafeConstructor().construct(s)
        def dump(o):
            return str(o)
    """))
    (root / "constructor.py").write_text(textwrap.dedent("""
        class SafeConstructor:
            def construct(self, s):
                return s
        class FullConstructor(SafeConstructor):
            def construct(self, s):
                return self.apply_python(s)
            def apply_python(self, s):
                return eval(s)
    """))
    return root


def test_changed_functions_from_diff():
    pre = "def a():\n    return 1\n\ndef b():\n    return 2\n"
    post = "def a():\n    return 1\n\ndef b():\n    return 3\n"
    diff = "@@ -5 +5 @@\n-    return 2\n+    return 3\n"
    assert S.changed_functions(pre, post, diff, "m") == ["m.b"]


def test_public_lift_follows_package_call_graph(tmp_path):
    g = S.PackageGraph(_pkg(tmp_path), "minyaml")
    target = {"minyaml.constructor.FullConstructor.apply_python"}
    assert g.path_to("minyaml.load", target)[-1] == "minyaml.constructor.FullConstructor.apply_python"
    assert g.path_to("minyaml.dump", target) is None


class FakeClient:
    model = "fake"

    def __init__(self, reply):
        self.reply = reply

    def complete(self, messages, max_tokens, timeout):
        assert "<diff-" in messages[1]["content"]  # untrusted diff is fenced
        return json.dumps(self.reply), {}


def test_model_may_only_narrow_or_name_existing_symbols(tmp_path, monkeypatch):
    root = _pkg(tmp_path)
    fix = {"changes": [{"diff": "@@ -1 +1 @@", "file": "x", "pre": "", "post": "", "module": "minyaml.constructor"}], "root": root, "commit": "c"}
    monkeypatch.setattr(S, "fetch_fix", lambda *a, **k: fix)
    monkeypatch.setattr(S, "changed_functions", lambda *a, **k: ["minyaml.constructor.FullConstructor.apply_python"])
    adv = {"id": "GHSA-x", "summary": "", "references": [{"url": "https://github.com/o/r/commit/abcdef1"}]}
    client = FakeClient({"symbols": ["minyaml.load", "minyaml.totally_made_up", "minyaml.api.dump"], "rationale": "r"})
    r = S.derive(adv, "minyaml", client)
    assert r["model"]["kept"] == ["minyaml.load"]
    assert r["model"]["dropped"] == ["minyaml.totally_made_up"]
    assert r["model"]["exists_unverified_path"] == ["minyaml.api.dump"]
    assert r["source"] == "model, validated" and "minyaml.totally_made_up" not in r["symbols"]


def test_guard_rule_from_logic_fix():
    pre = "import os\ndef dl(base, n):\n    p = os.path.join(base, n)\n    return open(p).read()\n"
    post = ("import os\ndef dl(base, n):\n    p = os.path.realpath(os.path.join(base, n))\n"
            "    if not p.startswith(base):\n        raise ValueError\n    return open(p).read()\n")
    rules = guard_candidates(pre, post)
    r = next(x for x in rules if x["call"] == "open" and x["unguarded"]["by"] == ["os.path.realpath"])
    assert match_source(r, pre) and not match_source(r, post)
    other = "import os\ndef g(root, f):\n    with open(os.path.abspath(os.path.join(root, f))) as h:\n        return h.read()\n"
    fam = {"call": "open", "unguarded": {"by": ["os.path.realpath", "os.path.abspath", ".startswith"]}}
    assert not match_source(fam, other)  # guard wrapping the argument counts


def test_corpus_memo_distinguishes_guard_rules(tmp_path):
    from variantry.gate import Corpus
    (tmp_path / "m.py").write_text("import os\ndef f(p):\n    return open(os.path.realpath(p))\n")
    c = Corpus([str(tmp_path)])
    assert len(c.hits({"call": "open"})) == 1
    assert c.hits({"call": "open", "unguarded": {"by": ["os.path.realpath"]}}) == []


def test_model_budget_exhaustion_keeps_baseline_rules():
    from variantry.llm import Budget, Proposer
    from variantry.pipeline import derive
    pre = "import yaml\ndef f(p):\n    return yaml.load(open(p))\n"
    post = "import yaml\ndef f(p):\n    return yaml.load(open(p), Loader=yaml.SafeLoader)\n"
    base = derive("b", pre, post, None)
    prop = Proposer(FakeClient({"detectors": []}), None, Budget(max_calls=0))
    d = derive("m", pre, post, None, prop)
    assert base.rules and len(d.rules) == len(base.rules)
    assert d.model["error"].startswith("model call budget")


def test_prime_accepts_nested_names_with_extension():
    from variantry.match import facts, prime
    src = 'package x\nimport "os/exec"\nfunc f(c string) { exec.Command("sh", "-c", c) }\n'
    prime([(src, "go", "go/case_pre/main.go")])
    assert facts(src, "go", "go/case_pre/main.go")
