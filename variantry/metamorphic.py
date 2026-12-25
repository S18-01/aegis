"""Metamorphic robustness: rules must give the same answer when the input
changes in ways that don't change its meaning.

Each transform rewrites code without changing behaviour: renamed locals,
aliased or re-shaped imports, literals hoisted into variables, reordered
keywords, fully-qualified names, formatting and dead-code noise. A rule
that flags the original but not the transform (or the reverse) is brittle,
and that's a finding about the engine, not the code.

    python -m variantry.metamorphic results/baseline.json --out results/metamorphic.json
"""
from __future__ import annotations

import argparse
import ast
import builtins
import json
import re
import sys
from pathlib import Path

from .match import match

BUILTINS = set(dir(builtins))


# ------------------------------ Python ------------------------------------

class _Renamer(ast.NodeTransformer):
    def __init__(self, keep):
        self.keep, self.map = keep, {}

    def _new(self, n):
        if n in self.keep or n in BUILTINS or n.startswith("__"):
            return n
        return self.map.setdefault(n, f"v{len(self.map)}_")

    def visit_arg(self, node):
        if node.arg not in ("self", "cls"):
            node.arg = self._new(node.arg)
        return node

    def visit_Name(self, node):
        if node.id in self.map or isinstance(node.ctx, ast.Store):
            node.id = self._new(node.id)
        return node


def _imported_names(tree):
    names = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            names |= {(a.asname or a.name).split(".")[0] for a in n.names}
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(n.name)
    return names


def py_rename_locals(src):
    tree = ast.parse(src)
    keep = _imported_names(tree)
    # module-level names that are read but never bound stay as they are (unknown provenance)
    bound = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
    bound |= {a.arg for a in ast.walk(tree) if isinstance(a, ast.arg)}
    free = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} - bound
    tree = _Renamer(keep | free).visit(tree)
    return ast.unparse(ast.fix_missing_locations(tree))


def py_alias_imports(src):
    tree = ast.parse(src)
    ren = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.asname is None and "." not in a.name:
                    a.asname = f"m_{a.name}"
                    ren[a.name] = a.asname
        elif isinstance(n, ast.ImportFrom):
            for a in n.names:
                if a.asname is None and a.name != "*":
                    a.asname = f"f_{a.name}"
                    ren[a.name] = a.asname
    for n in ast.walk(tree):
        if isinstance(n, ast.Name) and n.id in ren:
            n.id = ren[n.id]
    return ast.unparse(tree)


class _Hoist(ast.NodeTransformer):
    """f(x, k=True) -> _h0 = True; f(x, k=_h0)  (statement-level calls in a body)"""

    def __init__(self):
        self.n = 0

    def _body(self, body):
        out = []
        for st in body:
            pre = []
            for node in ast.walk(st):
                if isinstance(node, ast.Call) and not isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.If, ast.For, ast.While, ast.With, ast.Try)):
                    for kw in node.keywords:
                        if isinstance(kw.value, ast.Constant):
                            name = f"h{self.n}_"
                            self.n += 1
                            pre.append(ast.Assign([ast.Name(name, ast.Store())], kw.value))
                            kw.value = ast.Name(name, ast.Load())
                    for i, a in enumerate(node.args):
                        if isinstance(a, ast.Constant) and isinstance(a.value, (str, bool)):
                            name = f"h{self.n}_"
                            self.n += 1
                            pre.append(ast.Assign([ast.Name(name, ast.Store())], a))
                            node.args[i] = ast.Name(name, ast.Load())
            out += pre + [self.visit(st)]
        return out

    def visit_Module(self, node):
        node.body = self._body(node.body)
        return node

    def visit_FunctionDef(self, node):
        node.body = self._body(node.body)
        return node

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_With(self, node):
        node.body = self._body(node.body)
        return node


def py_hoist_literals(src):
    return ast.unparse(ast.fix_missing_locations(_Hoist().visit(ast.parse(src))))


def py_literal_via_helper(src):
    """k=True -> k=_c0() with `def _c0(): return True`: needs inter-procedural constants.
    Kept in the suite on purpose: it measures a known limit instead of hiding it."""
    tree = ast.parse(src)
    helpers = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            for kw in n.keywords:
                if isinstance(kw.value, ast.Constant):
                    name = f"c{len(helpers)}_"
                    helpers.append(ast.FunctionDef(name, ast.arguments([], [], None, [], [], None, []),
                                                   [ast.Return(kw.value)], [], None, None, []))
                    kw.value = ast.Call(ast.Name(name, ast.Load()), [], [])
    if not helpers:
        return src
    pos = max((i + 1 for i, st in enumerate(tree.body) if isinstance(st, (ast.Import, ast.ImportFrom))), default=0)
    tree.body[pos:pos] = helpers
    return ast.unparse(ast.fix_missing_locations(tree))


def py_reorder_kwargs(src):
    tree = ast.parse(src)
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and len(n.keywords) > 1 and all(k.arg for k in n.keywords):
            n.keywords.reverse()
    return ast.unparse(tree)


def py_noise(src):
    tree = ast.parse(src)
    tree.body.insert(0, ast.Expr(ast.Constant("Module docstring added by a metamorphic transform.")))
    tree.body.append(ast.If(ast.Constant(False), [ast.Pass()], []))
    return "# reformatted\n" + ast.unparse(ast.fix_missing_locations(tree)).replace("\n", "\n\n")


# ------------------------------- Go ---------------------------------------

def go_alias_imports(src):
    out = src
    for path in re.findall(r'^\s*"([\w./-]+)"\s*$', src, flags=re.M):
        last = path.rsplit("/", 1)[-1]
        alias = f"z{last}"
        out = re.sub(rf'^(\s*)"{re.escape(path)}"\s*$', rf'\1{alias} "{path}"', out, count=1, flags=re.M)
        head, _, body = out.partition(")\n")
        body = re.sub(rf"\b{re.escape(last)}\.", f"{alias}.", body)
        out = head + ")\n" + body
    return out


def go_hoist_literals(src):
    """exec.Command("sh", ...) -> const zk0 = "sh" at file level, use zk0"""
    consts, n = [], [0]

    def rep(m):
        name = f"zk{n[0]}"
        n[0] += 1
        consts.append(f"const {name} = {m.group(0)}")
        return name

    head, sep, body = src.partition(")\n")
    body = re.sub(r'(?<=\()\s*"[^"\n]*"(?=\s*[,)])', lambda m: rep(re.match(r'\s*(".*")', m.group(0))), body)
    body = re.sub(r'(?<=:\s)(true|false)\b', lambda m: rep(m), body)
    return head + sep + "\n" + "\n".join(consts) + "\n" + body


def go_noise(src):
    return src.replace("\n", "\n\n").replace("func ", "// metamorphic noise\nfunc ") + "\nfunc unusedHelper() int { return 1 }\n"


# ------------------------------ Java --------------------------------------

def java_fqn(src):
    imports = dict((m.group(2), m.group(1) + "." + m.group(2)) for m in re.finditer(r"^import ([\w.]+)\.(\w+);", src, re.M))
    head, sep, body = src.partition("\nclass ")
    for simple, fq in imports.items():
        body = re.sub(rf"(?<![\w.]){simple}\.(?=[a-z])", fq + ".", body)
    return head + sep + body


def java_hoist_literals(src):
    lines, out, n = src.split("\n"), [], 0
    for ln in lines:
        m = re.search(r'(\w+)\(\s*("[^"\n]*")\s*\)', ln)
        if m and ln.startswith("    ") and not ln.strip().startswith(("//", "import")):
            name = f"hk{n}"
            n += 1
            indent = re.match(r"\s*", ln).group(0)
            out.append(f"{indent}final String {name} = {m.group(2)};")
            ln = ln[:m.start(2)] + name + ln[m.end(2):]
        out.append(ln)
    return "\n".join(out)


def java_noise(src):
    return "// metamorphic noise\n" + src.replace("{\n", "{\n    // comment\n\n").replace("\nclass ", "\n/** doc */\nclass ")


TRANSFORMS = {
    "python": {"rename_locals": py_rename_locals, "alias_imports": py_alias_imports,
               "hoist_literals": py_hoist_literals, "reorder_kwargs": py_reorder_kwargs, "noise": py_noise,
               "literal_via_helper": py_literal_via_helper},
    "go": {"alias_imports": go_alias_imports, "hoist_literals": go_hoist_literals, "noise": go_noise},
    "java": {"fully_qualify": java_fqn, "hoist_literals": java_hoist_literals, "noise": java_noise},
}


def _parses(src, lang):
    if lang == "python":
        try:
            ast.parse(src)
            return True
        except SyntaxError:
            return False
    from .match import facts
    return bool(facts(src, lang, "t")) or not src.strip()


def run(baseline: dict, cases_dir: Path) -> dict:
    cases = {json.loads(p.read_text())["id"]: json.loads(p.read_text()) for p in cases_dir.glob("*.json")}
    per_t: dict = {}
    flips_all = []
    total = same = 0
    for row in baseline["cases"]:
        rules = row["rules"]
        if not rules:
            continue
        c = cases[row["id"]]
        lang = c.get("lang", "python")
        units = [("pre", c["pre"]), ("post", c["post"])] + [(f"vp{i}", v) for i, v in enumerate(c["variants_pos"])] + \
                [(f"vn{i}", v) for i, v in enumerate(c["variants_neg"])]
        for tname, fn in TRANSFORMS[lang].items():
            st = per_t.setdefault(f"{lang}:{tname}", {"units": 0, "stable": 0, "skipped": 0})
            for uname, src in units:
                try:
                    t = fn(src)
                except Exception:
                    st["skipped"] += 1
                    continue
                if t == src or not _parses(t, lang):
                    st["skipped"] += 1
                    continue
                a = any(match(r, src, lang) for r in rules)
                b = any(match(r, t, lang) for r in rules)
                st["units"] += 1
                total += 1
                if a == b:
                    st["stable"] += 1
                    same += 1
                else:
                    flips_all.append({"case": row["id"], "lang": lang, "transform": tname, "unit": uname,
                                      "original": a, "transformed": b, "code": t[:600]})
    for st in per_t.values():
        st["stability"] = round(st["stable"] / max(1, st["units"]), 4)
    return {"metrics": {"units": total, "stable": same, "stability": round(same / max(1, total), 4),
                        "by_transform": per_t}, "flips": flips_all}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("baseline")
    ap.add_argument("--cases", default=str(Path(__file__).resolve().parent.parent / "bench" / "cases"))
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    res = run(json.loads(Path(a.baseline).read_text()), Path(a.cases))
    print(json.dumps(res["metrics"], indent=2))
    for f in res["flips"][:30]:
        print(f"FLIP {f['case']:24} {f['transform']:15} {f['unit']:5} {f['original']} -> {f['transformed']}")
    if a.out:
        Path(a.out).write_text(json.dumps(res, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
