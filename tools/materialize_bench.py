"""Write the benchmark's code (pre, post, variants) to disk as buildable source
trees, one per language, so CodeQL can extract them. Prints the manifest path.

    python tools/materialize_bench.py --out build/bench-src
"""
import argparse
import glob
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def units(c):
    yield "pre", c["pre"]
    yield "post", c["post"]
    for i, v in enumerate(c["variants_pos"]):
        yield f"vp{i}", v
    for i, v in enumerate(c["variants_neg"]):
        yield f"vn{i}", v


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="build/bench-src")
    a = ap.parse_args()
    out = Path(a.out)
    manifest = []
    for f in sorted(glob.glob(str(ROOT / "bench/cases/*.json"))):
        c = json.loads(Path(f).read_text())
        lang = c.get("lang", "python")
        for tag, src in units(c):
            safe = re.sub(r"[^A-Za-z0-9]", "_", f"{c['id']}_{tag}")
            if lang == "python":
                p = out / "python" / f"{safe}.py"
            elif lang == "go":
                p = out / "go" / safe / "main.go"
                src = re.sub(r"^package main", f"package {safe.lower()}", src, flags=re.M)
            else:
                p = out / "java" / f"{safe}.java"
                src = re.sub(r"\bclass C\b", f"class {safe}", src)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(src)
            manifest.append({"case": c["id"], "lang": lang, "unit": tag, "path": str(p.relative_to(out)), "source": src})
    (out / "go").mkdir(parents=True, exist_ok=True)
    (out / "go" / "go.mod").write_text("module variantrybench\n\ngo 1.22\n\nrequire golang.org/x/crypto v0.31.0\n")
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1))
    print(out / "manifest.json", len(manifest), "files")


if __name__ == "__main__":
    main()
