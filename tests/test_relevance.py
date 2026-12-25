import json
from pathlib import Path

import pytest

from variantry.relevance import tier

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("rule,lang", [
    ({"call": "java.util.Queue.add"}, "java"),
    ({"call": "java.util.concurrent.ConcurrentMap.putIfAbsent", "args": {"0": {"tainted": True}}}, "java"),
    ({"call": "ValueError", "args": {"0": {"non_constant": True}}}, "python"),
    ({"call": "io.BytesIO().read"}, "python"),
    ({"call": "re.compile"}, "python"),
    ({"call": "code.gitea.io/gitea/models/repo.UpdateAttachment"}, "go"),
    ({"call": "go.uber.org/zap.S().Infow", "args": {"1": {"constant_in": ["enabled"]}}}, "go"),
])
def test_diff_artifacts_are_project_local(rule, lang):
    assert tier(rule, lang) == "project-local"


@pytest.mark.parametrize("rule,lang", [
    ({"call": "os.system", "args": {"0": {"non_constant": True}}}, "python"),
    ({"call": "org.slf4j.Logger.debug", "args": {"0": {"constant_in": ["Credentials: {}"]}}}, "java"),
    ({"call": "github.com/peterbourgon/diskv.Options{}", "kwargs": {"FilePerm": {"missing": True}}}, "go"),
    ({"call": "crypto/tls.Config{}", "kwargs": {"MinVersion": {"missing": True}}}, "go"),
    ({"call": "fmt.Sprintf", "args": {"0": {"constant_in": ["SELECT * FROM t WHERE id = '%s'"]}}}, "go"),
    ({"call": "yaml.load", "kwargs": {"Loader": {"missing": True}}}, "python"),
    ({"call": "tempfile.mktemp"}, "python"),
])
def test_security_rules_are_general(rule, lang):
    assert tier(rule, lang) == "general"


def test_curated_pack_is_mostly_general():
    rules = json.loads((ROOT / "results" / "pack.json").read_text())["rules"]
    general = [r for r in rules if tier(r, r.get("lang", "python")) == "general"]
    assert len(general) / len(rules) > 0.9
