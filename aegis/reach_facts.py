"""Reachability for Go and Java, from the same call facts the matcher uses.

Entry points:
  Go    main.main, init, functions handed to a router/server/goroutine
        (http.HandleFunc, mux.HandleFunc, go f(), callbacks), and, for a
        library package with no main, its exported functions
  Java  static main, methods with routing/listener annotations (@GetMapping,
        @PostMapping, @Path, @KafkaListener, @Scheduled, ...), servlet doGet/doPost,
        and, for a library with no framework entry points, public methods of public classes

Edges: a call fact inside function F whose callee resolves to a defined
function G. Go: same-package calls and methods by name on package types.
Java: calls whose receiver type is a class defined in the service (fields,
locals and parameters are typed by declaration).

Like the Python analysis, it says "unreachable" only when no entry point
reaches the call; reflection (Go reflect.Value.Call, Java Class.forName /
Method.invoke) in reachable code makes the answer "unknown".
"""
from __future__ import annotations

import os
from collections import deque
from dataclasses import dataclass, field

from .facts import facts_for_files

DYNAMIC = {"go": ("reflect.Value.Call", "reflect.Value.MethodByName", "plugin.Open", "plugin.Plugin.Lookup"),
           "java": ("java.lang.Class.forName", "java.lang.reflect.Method.invoke", "java.lang.reflect.Constructor.newInstance",
                    "java.lang.Class.newInstance", "java.util.ServiceLoader.load", "javax.script.ScriptEngine.eval")}
ROUTERS = (".HandleFunc", ".Handle", ".GET", ".POST", ".PUT", ".DELETE", ".Get", ".Post", ".Put", ".Delete",
           ".Group", ".Use", ".AddFunc", ".Register", "net/http.HandlerFunc")


@dataclass
class FGraph:
    lang: str
    defs: dict                       # name -> def record
    calls: dict                      # func -> [fact]
    edges: dict = field(default_factory=dict)
    entries: dict = field(default_factory=dict)  # func -> reason
    parent: dict = field(default_factory=dict)


def build(root: str, lang: str) -> FGraph:
    ext = ".go" if lang == "go" else ".java"
    files = []
    for dp, dn, fn in os.walk(root):
        dn[:] = sorted(d for d in dn if d not in ("vendor", ".git", "test", "tests", "testdata"))
        files += [os.path.join(dp, f) for f in sorted(fn) if f.endswith(ext) and not f.endswith("_test.go")]
    allf = [x for fl in facts_for_files(files, lang).values() for x in fl]
    defs = {d["def"]: d for d in allf if "def" in d}
    calls: dict = {}
    for f in allf:
        if "callee" in f:
            calls.setdefault(f.get("func", "?"), []).append(f)
    g = FGraph(lang, defs, calls)
    by_short = {}
    for name in defs:
        by_short.setdefault(name.split(".")[-1], []).append(name)
    for func, fs in calls.items():
        out = set()
        for f in fs:
            c = f["callee"].replace("()", "")
            if c in defs:
                out.add(c)
            elif lang == "java":
                # receiver typed as a class defined here: Importer.importStatement
                parts = c.split(".")
                if len(parts) >= 2 and f"{parts[-2]}.{parts[-1]}" in defs:
                    out.add(f"{parts[-2]}.{parts[-1]}")
            elif lang == "go" and f.get("method"):
                for cand in by_short.get(f["method"], []):  # method on a package type
                    if cand.count(".") == 2:
                        out.add(cand)
            for h in f.get("handler") or []:
                if h in defs:
                    out.add(h)
                    if any(f["callee"].endswith(r) or f["callee"] == r for r in ROUTERS):
                        g.entries.setdefault(h, f"handler registered via {f['callee']}")
                elif ".*." in h:
                    for cand in by_short.get(h.rsplit(".", 1)[-1], []):
                        out.add(cand)
        g.edges[func] = out
    for name, d in defs.items():
        short = name.split(".")[-1]
        if lang == "go" and (name.endswith("main.main") or short == "init"):
            g.entries[name] = "main" if short == "main" else "init"
        if lang == "java" and d.get("entry"):
            g.entries[name] = d["entry"]
    if lang == "go":
        for name in calls:
            if name.endswith(".<init>"):
                g.entries[name] = "package initialisation"
    if not any(r not in ("package initialisation",) for r in g.entries.values()):
        for name, d in defs.items():  # a library: its public API is the entry surface
            if d.get("exported"):
                g.entries[name] = "public API (library)"
    g.parent = {e: None for e in g.entries}
    dq = deque(g.entries)
    while dq:
        q = dq.popleft()
        for n in g.edges.get(q, ()):
            if n not in g.parent:
                g.parent[n] = q
                dq.append(n)
    return g


def _chain(g: FGraph, func: str):
    out, cur = [], func
    while cur:
        out.append(cur)
        cur = g.parent[cur]
    return list(reversed(out))


def finding(g: FGraph, file: str, line: int) -> dict:
    """Reachability of the call at file:line. status: reachable | unreachable | unknown."""
    func = None
    for fn, fs in g.calls.items():
        if any(os.path.basename(f["file"]) == os.path.basename(file) and f["line"] == line for f in fs):
            func = fn
            break
    dyn = [(fn, f["callee"], f["line"]) for fn in g.parent for f in g.calls.get(fn, [])
           if any(f["callee"] == d or (d.startswith(".") and f["callee"].endswith(d)) for d in DYNAMIC[g.lang])]
    if func is None:
        return {"status": "unknown", "why": "call site not found in the call graph", "path": None, "dynamic": dyn}
    if func in g.parent:
        ch = _chain(g, func)
        return {"status": "reachable", "why": f"entry ({g.entries[ch[0]]}) -> " + " -> ".join(ch), "path": ch,
                "entry": g.entries[ch[0]], "func": func, "dynamic": dyn}
    if dyn:
        return {"status": "unknown", "why": "no static path, but reflection is reachable", "path": None, "func": func, "dynamic": dyn}
    return {"status": "unreachable", "why": f"no entry point reaches {func}", "path": None, "func": func, "dynamic": []}


def tainted_at(g: FGraph, file: str, line: int) -> list[int]:
    for fs in g.calls.values():
        for f in fs:
            if os.path.basename(f["file"]) == os.path.basename(file) and f["line"] == line:
                return [i for i, a in enumerate(f.get("args") or []) if a.get("tainted")]
    return []


def triage(g: FGraph, rule: dict, file: str, line: int) -> tuple[str, dict]:
    """Deterministic verdict for a Go/Java finding. Rules about data (formatted/tainted
    arguments) need tainted data at the site; configuration rules (InsecureSkipVerify,
    an unhardened parser) are exploitable once reachable, because the weakness is live."""
    r = finding(g, file, line)
    if r["status"] == "unreachable":
        return "not_exploitable", r
    if r["status"] == "unknown" or r.get("dynamic") and r["status"] != "reachable":
        return "needs_review", r
    data_rule = any(next(iter(c)) in ("tainted", "formatted", "non_constant") for c in (rule.get("args") or {}).values())
    if data_rule and not tainted_at(g, file, line):
        return "needs_review", r
    return "exploitable", r
