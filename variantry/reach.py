"""Is the vulnerable code actually reachable from this service?

Builds a static call graph for a Python project: every function and method,
the internal calls between them, and every call out to a third-party symbol
(resolved through imports, with typed receivers). Then walks from the
service's entry points.

Entry points: module top-level code (runs on import), `if __name__ ==
"__main__"` blocks, decorated functions (routes, CLI commands, tasks, handlers)
and functions named in [project.scripts]-style `entrypoints.txt` if present.

Answers, per vulnerable symbol set:
  affected             a path from an entry point reaches a vulnerable call
  not_affected         the package is used, but no vulnerable call is reachable
                       (vulnerable_code_not_in_execute_path), or not imported at all
  under_investigation  reachable code uses dynamic dispatch (getattr with a
                       computed name, importlib, __import__, eval/exec) so a static
                       "no" would not be trustworthy, or the advisory names no symbols

It answers "no" only when it can show it. Anything it can't see is not a "no".
"""
from __future__ import annotations

import ast
import os
from collections import deque
from dataclasses import dataclass, field

from .detector import _analyse, _Resolver, dotted, qualify

DYNAMIC = {"getattr", "importlib.import_module", "__import__", "eval", "exec", "importlib.__import__"}


@dataclass
class Func:
    qname: str
    file: str
    line: int
    entry: str | None = None
    internal: set = field(default_factory=set)
    external: list = field(default_factory=list)  # (symbol, line)
    dynamic: list = field(default_factory=list)


@dataclass
class Graph:
    funcs: dict
    imports: set  # top-level packages imported anywhere


def _module_name(root: str, path: str) -> str:
    rel = os.path.relpath(path, root)[:-3].replace(os.sep, ".")
    return rel[:-9] if rel.endswith(".__init__") else rel


def build(root: str) -> Graph:
    funcs: dict[str, Func] = {}
    imports: set[str] = set()
    modules: dict[str, tuple] = {}
    for dp, dn, fn in os.walk(root):
        dn[:] = sorted(d for d in dn if d not in ("__pycache__", ".git", "tests", "test", ".venv", "venv"))
        for f in sorted(fn):
            if f.endswith(".py"):
                p = os.path.join(dp, f)
                try:
                    tree = ast.parse(open(p, encoding="utf-8", errors="replace").read(), p)
                except SyntaxError:
                    continue
                modules[_module_name(root, p)] = (p, tree)
    local_mods = set(modules)
    entry_names = set()
    ep = os.path.join(root, "entrypoints.txt")
    if os.path.exists(ep):
        entry_names = {l.strip() for l in open(ep) if l.strip() and not l.startswith("#")}

    for mod, (path, tree) in modules.items():
        res = _Resolver()
        res.visit(tree)
        # relative imports resolve to local modules
        for n in ast.walk(tree):
            if isinstance(n, ast.ImportFrom) and n.level:
                base = mod.split(".")[: -n.level] if n.level <= mod.count(".") + 1 else []
                pkg = ".".join(base + ([n.module] if n.module else []))
                for a in n.names:
                    res.alias[a.asname or a.name] = f"{pkg}.{a.name}" if pkg else a.name
        for name, target in res.alias.items():
            top = target.split(".")[0]
            if not any(target == m or target.startswith(m + ".") for m in local_mods):
                imports.add(top)
        recv, _, _ = _analyse(tree, res.alias)

        top = Func(f"{mod}.<module>", path, 1, entry="import-time")
        funcs[top.qname] = top
        owner: dict[int, Func] = {}

        def visit(node, scope_q, func):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    q = f"{scope_q}.{child.name}"
                    f = Func(q, path, child.lineno)
                    if child.decorator_list:
                        f.entry = "decorated: @" + (dotted(child.decorator_list[0].func if isinstance(child.decorator_list[0], ast.Call) else child.decorator_list[0]) or "?")
                    if q.split(".", 1)[-1] in entry_names or q in entry_names:
                        f.entry = "declared entry point"
                    funcs[q] = f
                    visit(child, q, f)
                elif isinstance(child, ast.ClassDef):
                    visit(child, f"{scope_q}.{child.name}", func)
                else:
                    if isinstance(child, ast.If) and _is_main_guard(child):
                        mf = Func(f"{mod}.<main>", path, child.lineno, entry="__main__")
                        funcs[mf.qname] = mf
                        visit(child, scope_q, mf)
                        continue
                    if isinstance(child, ast.Call):
                        owner[id(child)] = func
                    visit(child, scope_q, func)

        visit(tree, mod, top)
        for n in ast.walk(tree):
            if not isinstance(n, ast.Call) or id(n) not in owner:
                continue
            f = owner[id(n)]
            if id(n) in recv:
                sym = f"{recv[id(n)]}.{n.func.attr}"
            else:
                d = dotted(n.func)
                if not d:
                    continue
                sym = qualify(d, res.alias)
                if "." not in d and d not in res.alias and d not in __builtins__.__class__.__dict__ and d not in dir(__import__("builtins")):
                    sym = f"{mod}.{d}"  # same-module function
                elif d.startswith("self.") and d.count(".") == 1:
                    cls = f.qname.rsplit(".", 1)[0]
                    sym = f"{cls}.{d.split('.', 1)[1]}"
            if sym in DYNAMIC or d_is_dynamic(n, res.alias):
                if not (sym == "getattr" and len(n.args) > 1 and isinstance(n.args[1], ast.Constant)):
                    f.dynamic.append((sym, n.lineno))
            if any(sym == m or sym.startswith(m + ".") for m in local_mods):
                f.internal.add(sym)
            else:
                f.external.append((sym, n.lineno))
    # resolve internal edges to defined functions (calls to classes -> __init__)
    for f in funcs.values():
        resolved = set()
        for s in f.internal:
            if s in funcs:
                resolved.add(s)
            elif f"{s}.__init__" in funcs:
                resolved.add(f"{s}.__init__")
        f.internal = resolved
    return Graph(funcs, imports)


def d_is_dynamic(n, alias) -> bool:
    d = dotted(n.func)
    return bool(d) and qualify(d, alias) in DYNAMIC


def _is_main_guard(node: ast.If) -> bool:
    t = node.test
    return (isinstance(t, ast.Compare) and isinstance(t.left, ast.Name) and t.left.id == "__name__"
            and any(isinstance(c, ast.Constant) and c.value == "__main__" for c in t.comparators))


@dataclass
class Reach:
    status: str
    justification: str | None
    paths: list
    unreached_calls: list
    dynamic: list
    detail: str


def _matches(sym: str, vuln: set) -> bool:
    return sym in vuln or any(v.startswith(".") and sym.endswith(v) for v in vuln)


def reachable(g: Graph, package: str, symbols: list[str] | None) -> Reach:
    pkg = package.lower().replace("-", "_")
    import_names = {pkg, {"pyyaml": "yaml", "pillow": "PIL", "pyjwt": "jwt", "beautifulsoup4": "bs4"}.get(pkg, pkg)}
    if not (g.imports & import_names):
        return Reach("not_affected", "vulnerable_code_not_in_execute_path", [], [], [],
                     f"{package} is never imported by this service")
    if not symbols:
        return Reach("under_investigation", None, [], [], [],
                     "advisory names no vulnerable functions; package is imported")
    vuln = set(symbols)
    entries = [q for q, f in g.funcs.items() if f.entry]
    parent: dict[str, str | None] = {q: None for q in entries}
    dq = deque(entries)
    while dq:
        q = dq.popleft()
        for nxt in g.funcs[q].internal:
            if nxt not in parent:
                parent[nxt] = q
                dq.append(nxt)
    paths, dynamic = [], []
    for q in parent:
        f = g.funcs[q]
        dynamic += [(q, s, ln) for s, ln in f.dynamic]
        for sym, ln in f.external:
            if _matches(sym, vuln):
                chain, cur = [], q
                while cur:
                    chain.append(cur)
                    cur = parent[cur]
                chain.reverse()
                paths.append({"entry": g.funcs[chain[0]].entry, "chain": chain, "call": sym,
                              "site": f"{os.path.basename(f.file)}:{ln}"})
    unreached = [{"func": q, "call": s, "site": f"{os.path.basename(f.file)}:{ln}"}
                 for q, f in g.funcs.items() if q not in parent for s, ln in f.external if _matches(s, vuln)]
    if paths:
        return Reach("affected", None, paths, unreached, dynamic, f"{len(paths)} reachable call(s) to the vulnerable code")
    if dynamic:
        return Reach("under_investigation", None, [], unreached, dynamic,
                     "no static path, but reachable code dispatches dynamically")
    return Reach("not_affected", "vulnerable_code_not_in_execute_path", [], unreached, [],
                 f"{package} is imported but no reachable code calls {', '.join(sorted(vuln))}"
                 + (f" ({len(unreached)} unreachable call site(s))" if unreached else ""))
