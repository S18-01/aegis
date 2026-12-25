import json, os, subprocess, sys, tempfile, textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_scale_cache_and_dedupe(tmp_path):
    fleet = tmp_path / "fleet"
    for name in ("svc-a", "svc-b"):
        (fleet / name).mkdir(parents=True)
        (fleet / name / "app.py").write_text(textwrap.dedent("""
            import hashlib, requests
            def f(p):
                requests.get(p, verify=False)
                return hashlib.md5(p.encode()).hexdigest()
        """))
    (fleet / "svc-b" / "link").symlink_to(fleet / "svc-a")  # same files twice
    out = tmp_path / "scale.json"
    env = dict(os.environ, PYTHONPATH=str(ROOT), XDG_CACHE_HOME=str(tmp_path / "c"), HOME=str(tmp_path))
    subprocess.run([sys.executable, "-m", "variantry.scale", "--pack", str(ROOT / "results/pack.json"),
                    "--roots", str(fleet), "--out", str(out)], check=True, env=env, cwd=ROOT)
    d = json.loads(out.read_text())
    assert d["repos"] == 2 and d["files"] == 2
    assert d["warm_cached"] == d["files"]
    assert d["issues"] >= 2
