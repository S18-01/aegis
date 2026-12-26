import compileall
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_every_module_and_tool_compiles():
    for d in ("variantry", "tools", "bench"):
        assert compileall.compile_dir(str(ROOT / d), quiet=1, force=True), f"syntax error under {d}/"
