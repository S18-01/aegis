"""Fix-forward: replay the original fix onto every other instance of the bug.

A rule came from a fix. The fix says what "safe" looks like: the keyword the
fix added (Loader=yaml.SafeLoader, filter='data'), the field it removed
(InsecureSkipVerify), the constant it changed ("MD5" -> "SHA-256"), the call
it added on the object (dbf.setFeature(...)). For each finding, Variantry applies
that same edit at the finding's site, then verifies the patch:

  1. the patched file still parses
  2. the rule no longer matches at that site
  3. no rule in the pack matches more often than before (no new findings)

Patches that pass are emitted as a unified diff, labelled
  safe       edit only adds/hardens an option the fix itself used
  review     edit changes behaviour (removes an option, swaps an algorithm)
Findings with no replayable edit are left to a model or a person; a
model-written patch would go through the same three checks.

    python -m variantry.autofix examples/fleet --pack results/pack.json --sarif results/fleet-scan.sarif --out results/autofix.json
"""
from __future__ import annotations

import ast
import difflib
import json
import re
import sys
from pathlib import Path

from .detector import _Resolver, dotted, qualify
from .match import facts, match

ROOT = Path(__file__).resolve().parent.parent


def _case_for(rule: dict, pack: dict) -> dict | None:
    prov = pack["provenance"]["rules"].get(rule["id"])
    if not prov:
        return None
    p = ROOT / "bench" / "cases" / f"{prov['case']}.json"
    return json.loads(p.read_text()) if p.exists() else None


def _local_name(qual: str, target_alias: dict) -> str | None:
    """yaml.SafeLoader in a file that did `import yaml as y` -> y.SafeLoader"""
    best = None
    for local, full in target_alias.items():
        if qual == full or qual.startswith(full + "."):
            if best is None or len(full) > len(target_alias[best]):
                best = local
    if best is None:
        return None
    return best + qual[len(target_alias[best]):]


# ------------------------------ Python ------------------------------------

def _py_twin_kw(case: dict, rule: dict):
    """From the fixed code: keyword -> (qualified value or literal source) the fix used."""
    tree = ast.parse(case["post"])
    res = _Resolver()
    res.visit(tree)
    want = rule["call"] if isinstance(rule["call"], list) else [rule["call"]]
    out = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            q = dotted(n.func)
            q = qualify(q, res.alias) if q else None
            tail = "." + n.func.attr if isinstance(n.func, ast.Attribute) else None
            if q in want or (tail and any(w.endswith(tail) for w in want)):
                for k in n.keywords:
                    if k.arg in (rule.get("kwargs") or {}):
                        if isinstance(k.value, ast.Constant):
                            out[k.arg] = ("lit", ast.get_source_segment(case["post"], k.value))
                        else:
                            d = dotted(k.value)
                            out[k.arg] = ("name", qualify(d, res.alias)) if d else ("lit", ast.get_source_segment(case["post"], k.value))
    return out


def _py_patch(src: str, line: int, rule: dict, case: dict):
    twin = _py_twin_kw(case, rule)
    if not twin:
        return None, None
    tree = ast.parse(src)
    res = _Resolver()
    res.visit(tree)
    lines = src.splitlines(keepends=True)
    offs = [0]
    for l in lines:
        offs.append(offs[-1] + len(l))
    pos = lambda ln, col: offs[ln - 1] + len(lines[ln - 1].encode()[:col].decode(errors="ignore"))
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and n.lineno == line]
    for call in calls:
        edits, label = [], "safe"
        for k, (kind, val) in twin.items():
            text = _local_name(val, res.alias) if kind == "name" else val
            if text is None:  # needs an import the file doesn't have
                head = val.split(".")[0]
                text = val
                edits.append((0, 0, f"import {head}\n"))
            existing = next((kw for kw in call.keywords if kw.arg == k), None)
            if existing is not None:
                a = pos(existing.value.lineno, existing.value.col_offset)
                b = pos(existing.value.end_lineno, existing.value.end_col_offset)
                edits.append((a, b, text))
            else:
                end = pos(call.end_lineno, call.end_col_offset) - 1  # before ')'
                sep = ", " if (call.args or call.keywords) else ""
                edits.append((end, end, f"{sep}{k}={text}"))
        out = src
        for a, b, t in sorted(edits, key=lambda e: e[0], reverse=True):
            out = out[:a] + t + out[b:]
        return out, label
    return None, None


# --------------------------- Go / Java (text) -----------------------------

def _go_patch(src: str, line: int, rule: dict, case: dict):
    lines = src.split("\n")
    ln = lines[line - 1]
    for k, cond in (rule.get("kwargs") or {}).items():
        op = next(iter(cond))
        post_has = re.search(rf"\b{k}:\s*([^,}}]+)", case["post"])
        if op == "equals" and not post_has:  # the fix removed the field
            new = re.sub(rf"\s*\b{k}:\s*[^,}}]+,?", "", ln)
            new = new.replace("{,", "{").replace(", }", "}")
            if new != ln:
                lines[line - 1] = new
                return "\n".join(lines), "review"
        if post_has:
            val = post_has.group(1).strip()
            if re.search(rf"\b{k}:", ln):
                new = re.sub(rf"(\b{k}:\s*)[^,}}]+", rf"\g<1>{val}", ln)
            else:
                new = re.sub(r"\{\s*", "{" + f"{k}: {val}, ", ln, count=1).replace(", }", "}")
            if new != ln:
                lines[line - 1] = new
                return "\n".join(lines), "safe"
    return None, None


def _java_patch(src: str, line: int, rule: dict, case: dict):
    lines = src.split("\n")
    ln = lines[line - 1]
    for i, cond in (rule.get("args") or {}).items():
        op, vals = next(iter(cond.items()))
        if op == "constant_in":
            pre_lit = re.findall(r'"([^"]*)"', case["pre"])
            post_lit = re.findall(r'"([^"]*)"', case["post"])
            repl = next((p for a, p in zip(pre_lit, post_lit) if a in vals and p not in vals), None)
            for v in vals:
                if repl and f'"{v}"' in ln:
                    lines[line - 1] = ln.replace(f'"{v}"', f'"{repl}"', 1)
                    return "\n".join(lines), "review"
    after = rule.get("after")
    if after:
        m = after["missing_call"]
        added = next((l for l in case["post"].split("\n") if m + "(" in l and l not in case["pre"].split("\n")), None)
        var = re.search(r"(\w+)\s*=\s*[\w.]+\(", ln)
        if added and var:
            src_var = re.search(rf"(\w+){re.escape(m)}\(", added).group(1)
            indent = re.match(r"\s*", ln).group(0)
            lines.insert(line, indent + added.strip().replace(src_var + m, var.group(1) + m, 1))
            return "\n".join(lines), "safe"
    return None, None


def _parses(src: str, lang: str) -> bool:
    if lang == "python":
        try:
            ast.parse(src)
            return True
        except SyntaxError:
            return False
    return bool(facts(src, lang, "p"))


def fix_one(path: Path, rel: str, line: int, rule: dict, pack: dict) -> dict:
    lang = {".py": "python", ".go": "go", ".java": "java"}[path.suffix]
    case = _case_for(rule, pack)
    rec = {"file": rel, "line": line, "rule": rule["id"], "lang": lang}
    if not case:
        return {**rec, "status": "no_template", "why": "rule has no source fix to replay"}
    src = path.read_text()
    patch, label = {"python": _py_patch, "go": _go_patch, "java": _java_patch}[lang](src, line, rule, case)
    if patch is None:
        return {**rec, "status": "no_template", "why": "the fix's edit doesn't map onto this site; left to a model or a person"}
    if not _parses(patch, lang):
        return {**rec, "status": "rejected", "why": "patched file does not parse"}
    if any(m.line in (line, line + 1) for m in match(rule, patch, lang)):
        return {**rec, "status": "rejected", "why": "rule still matches after the patch"}
    before = {r["id"]: len(match(r, src, lang)) for r in pack["rules"] if r.get("lang", "python") == lang}
    after = {r["id"]: len(match(r, patch, lang)) for r in pack["rules"] if r.get("lang", "python") == lang}
    worse = [k for k in after if after[k] > before.get(k, 0)]
    if worse:
        return {**rec, "status": "rejected", "why": f"patch introduces new findings: {worse}"}
    diff = "".join(difflib.unified_diff(src.splitlines(True), patch.splitlines(True), f"a/{rel}", f"b/{rel}"))
    return {**rec, "status": "verified", "label": label, "from_fix": case["reference"], "diff": diff}


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("--pack", required=True)
    ap.add_argument("--sarif", required=True)
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    pack = json.loads(Path(a.pack).read_text())
    rules = {r["id"]: r for r in pack["rules"]}
    out = []
    for r in json.loads(Path(a.sarif).read_text())["runs"][0]["results"]:
        loc = r["locations"][0]["physicalLocation"]
        rel, line = loc["artifactLocation"]["uri"], loc["region"]["startLine"]
        out.append(fix_one(Path(a.target) / rel, rel, line, rules[r["ruleId"]], pack))
    for o in out:
        print(f"{o['status']:12} {o.get('label', ''):7} {o['file']}:{o['line']} {o['rule']}  {o.get('why', '')}")
        if o.get("diff"):
            print("    " + o["diff"].replace("\n", "\n    ").rstrip())
    summary = {"findings": len(out), "verified": sum(o["status"] == "verified" for o in out),
               "safe": sum(o.get("label") == "safe" for o in out), "review": sum(o.get("label") == "review" for o in out)}
    print(json.dumps(summary))
    if a.out:
        Path(a.out).write_text(json.dumps({"summary": summary, "patches": out}, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
