"""Detectors: small, declarative, auditable queries over Python source.

A detector is JSON, so a model can propose one, a human can review it in a
diff, and the validation gate can test it deterministically. It never contains
code that runs. Example:

    {"id": "VRY-YAML-LOAD", "title": "yaml.load without a safe Loader",
     "cwe": "CWE-502",
     "call": "yaml.load",
     "kwargs": {"Loader": {"not_in": ["yaml.SafeLoader", "yaml.CSafeLoader"]}}}

Matching resolves imports, so `import yaml as y; y.load(s)` and
`from yaml import load; load(s)` both match "yaml.load". A call pattern that
starts with "." (".extractall") matches a method of that name on any receiver,
for APIs reached through objects whose type static analysis can't see.

Conditions on arguments:
  kwargs: {name: {"missing": true}}            keyword absent
          {name: {"equals": <const>}}          keyword is that literal
          {name: {"not_in": [qualname|const]}} keyword absent, or not one of these
          {name: {"in": [qualname|const]}}     keyword present and one of these
  args:   {"0": {"non_constant": true}}         positional arg is not a literal
          {"0": {"formatted": true}}            arg is a string built by f-string, +, % or .format
                                                with non-literal parts (query/command construction)
          {"0": {"tainted": true}}              arg is reached by data from outside the function:
                                                a parameter, request.*, input(), sys.argv, os.environ
                                                (intra-procedural, flow-insensitive)
          {"0": {"constant_in": [...]}}         positional arg is one of these literals

Receivers are typed by the call that made them, so in
`with tarfile.open(p) as tf: tf.extractall(d)` the call is
"tarfile.open().extractall", distinct from zipfile.ZipFile().extractall.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass

ALLOWED_KEYS = {"id", "title", "cwe", "call", "kwargs", "args", "after", "unguarded", "lang", "severity", "message", "source"}
AFTER_OPS = {"missing_call"}
LANGS = {"python", "go", "java"}
KWARG_OPS = {"missing", "equals", "not_in", "in"}
ARG_OPS = {"non_constant", "constant_in", "formatted", "tainted"}


class DetectorError(ValueError):
    pass


def validate_schema(d: dict) -> dict:
    """Reject anything outside the small language. Model output is untrusted."""
    if not isinstance(d, dict):
        raise DetectorError("detector must be an object")
    extra = set(d) - ALLOWED_KEYS
    if extra:
        raise DetectorError(f"unknown fields: {sorted(extra)}")
    calls = d.get("call")
    calls = [calls] if isinstance(calls, str) else calls
    if not isinstance(calls, list) or not 1 <= len(calls) <= 12:
        raise DetectorError("call must be a dotted name, or a list of up to 12")
    for call in calls:
        if not isinstance(call, str) or not call or len(call) > 200 or not all(c.isalnum() or c in "._()/{}<>-" for c in call):
            raise DetectorError("call must be a dotted name like 'yaml.load' or '.extractall'")
        if call.startswith(".") and call.count(".") != 1:
            raise DetectorError("method patterns look like '.name'")
    for name, cond in (d.get("kwargs") or {}).items():
        if not isinstance(cond, dict) or len(cond) != 1 or next(iter(cond)) not in KWARG_OPS:
            raise DetectorError(f"kwargs.{name}: one of {sorted(KWARG_OPS)}")
    for idx, cond in (d.get("args") or {}).items():
        if not str(idx).isdigit():
            raise DetectorError("args keys are positional indexes")
        if not isinstance(cond, dict) or len(cond) != 1 or next(iter(cond)) not in ARG_OPS:
            raise DetectorError(f"args.{idx}: one of {sorted(ARG_OPS)}")
    after = d.get("after")
    if after is not None:
        if not isinstance(after, dict) or len(after) != 1 or next(iter(after)) not in AFTER_OPS \
                or not isinstance(next(iter(after.values())), str) or not next(iter(after.values())).startswith("."):
            raise DetectorError('after: {"missing_call": ".method"}')
    ug = d.get("unguarded")
    if ug is not None:
        by = ug.get("by") if isinstance(ug, dict) and set(ug) == {"by"} else None
        if not isinstance(by, list) or not 1 <= len(by) <= 12 or not all(
                isinstance(g, str) and g and len(g) <= 120 and all(c.isalnum() or c in "._" for c in g) for g in by):
            raise DetectorError('unguarded: {"by": ["os.path.realpath", ".startswith", ...]} (1-12 names)')
        if (d.get("lang") or "python") != "python":
            raise DetectorError("unguarded is evaluated on Python only")
    if d.get("lang") is not None and d["lang"] not in LANGS:
        raise DetectorError(f"lang: one of {sorted(LANGS)}")
    if not d.get("kwargs") and not d.get("args") and not after and any(c.startswith(".") for c in calls):
        raise DetectorError("a bare method pattern with no conditions would match far too much")
    return d


@dataclass(frozen=True)
class Match:
    file: str
    line: int
    call: str
    snippet: str


class _Resolver(ast.NodeVisitor):
    """Maps local names to fully qualified import names, per module."""

    def __init__(self):
        self.alias: dict[str, str] = {}

    def visit_Import(self, node):
        for a in node.names:
            self.alias[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]

    def visit_ImportFrom(self, node):
        if node.module and node.level == 0:
            for a in node.names:
                if a.name != "*":
                    self.alias[a.asname or a.name] = f"{node.module}.{a.name}"


SOURCE_CALLS = {"input", "sys.stdin.read", "sys.stdin.readline", "os.getenv", "os.environ.get"}
SOURCE_ATTRS = ("request.", "flask.request.", "sys.argv", "os.environ")


def _names_in(node) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _has_source(node, alias) -> bool:
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            d = dotted(n.func)
            if d and qualify(d, alias) in SOURCE_CALLS:
                return True
        if isinstance(n, (ast.Attribute, ast.Subscript)):
            d = dotted(n.value if isinstance(n, ast.Subscript) else n)
            if d:
                q = qualify(d, alias) + "."
                if q.startswith(SOURCE_ATTRS) or d.startswith(SOURCE_ATTRS) or (d + ".").startswith("request."):
                    return True
    return False


def _own_nodes(tree):
    """One pass: map each scope (module / function / lambda) to the nodes directly in it,
    in outer-before-inner order, with each scope's parent."""
    scopes = {tree: []}
    order = [(tree, None)]
    stack = [(tree, tree)]
    while stack:
        node, scope = stack.pop()
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                scopes[child] = []
                order.append((child, scope))
                scopes[scope].append(child)  # the def itself belongs to the outer scope
                stack.append((child, child))
            else:
                scopes[scope].append(child)
                stack.append((child, scope))
    return scopes, order


def _module_unknowns(tree, alias):
    # A name read at module level that nothing defines (no import, def, assignment or
    # builtin) has unknown provenance; treat it as untrusted rather than as safe.
    bound = set(alias) | _BUILTINS
    loads = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Name):
            (loads if isinstance(n.ctx, ast.Load) else bound).add(n.id)
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(n.name)
        elif isinstance(n, ast.arg):
            bound.add(n.arg)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            bound.update((a.asname or a.name).split(".")[0] for a in n.names)
    return loads - bound


_BUILTINS = set(dir(__import__("builtins")))


def _analyse(tree, alias):
    """Per call node: receiver type for methods, and its scope's tainted names."""
    recv: dict[int, str] = {}
    tainted_for: dict[int, set] = {}
    consts_for: dict[int, dict] = {}
    scopes, order = _own_nodes(tree)
    scope_consts: dict = {}
    scope_taint: dict = {}
    scope_types: dict = {}
    for scope, parent in order:
        nodes = scopes[scope]
        types: dict[str, str] = dict(scope_types.get(parent, {}))
        tainted: set[str] = set(scope_taint.get(parent, set()))  # closures see outer taint
        if isinstance(scope, ast.Module):
            tainted |= _module_unknowns(tree, alias)
        else:
            a = scope.args
            for arg in a.posonlyargs + a.args + a.kwonlyargs + ([a.vararg] if a.vararg else []) + ([a.kwarg] if a.kwarg else []):
                if arg.arg not in ("self", "cls"):
                    tainted.add(arg.arg)
        binds = []
        for n in nodes:
            if isinstance(n, ast.Assign):
                for t in n.targets:
                    for nm in ast.walk(t):
                        if isinstance(nm, ast.Name):
                            binds.append((nm.id, n.value))
            elif isinstance(n, (ast.AnnAssign, ast.AugAssign)) and isinstance(n.target, ast.Name) and n.value:
                binds.append((n.target.id, n.value))
            elif isinstance(n, ast.withitem) and isinstance(n.optional_vars, ast.Name):
                binds.append((n.optional_vars.id, n.context_expr))
            elif isinstance(n, (ast.For, ast.comprehension)) and isinstance(n.target, ast.Name):
                binds.append((n.target.id, n.iter))
            elif isinstance(n, ast.NamedExpr):
                binds.append((n.target.id, n.value))
        for name, val in binds:
            if isinstance(val, ast.Call):
                d = dotted(val.func)
                if d:
                    types[name] = qualify(d, alias) + "()"
        bind_names = [(name, _names_in(val), val) for name, val in binds]
        src = {name: _has_source(val, alias) for name, _, val in bind_names if name not in tainted}
        changed = True
        while changed:  # flow-insensitive fixpoint
            changed = False
            for name, names, val in bind_names:
                if name not in tainted and (names & tainted or src.get(name)):
                    tainted.add(name)
                    changed = True
        # constant propagation: a name bound exactly once, to a literal, in this scope
        counts: dict[str, int] = {}
        for name, _ in binds:
            counts[name] = counts.get(name, 0) + 1
        consts = dict(scope_consts.get(parent, {}))
        if isinstance(scope, ast.Module):
            defs: dict[str, int] = {}
            for st in ast.walk(tree):
                if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    defs[st.name] = defs.get(st.name, 0) + 1
            for st in tree.body:  # module functions that take nothing and only return a literal
                if isinstance(st, ast.FunctionDef) and defs[st.name] == 1 and not st.decorator_list \
                        and not (st.args.args or st.args.posonlyargs or st.args.kwonlyargs or st.args.vararg or st.args.kwarg) \
                        and len(st.body) == 1 and isinstance(st.body[0], ast.Return) and isinstance(st.body[0].value, ast.Constant):
                    consts["()" + st.name] = st.body[0].value.value
        for name, val in binds:
            if counts[name] == 1 and isinstance(val, ast.Constant) and name not in tainted:
                consts[name] = val.value
            elif name in consts:
                consts.pop(name)
        scope_taint[scope], scope_types[scope], scope_consts[scope] = tainted, types, consts
        for n in nodes:
            if isinstance(n, ast.Call):
                if isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name) and n.func.value.id in types:
                    recv[id(n)] = types[n.func.value.id]
                tainted_for[id(n)] = tainted
                consts_for[id(n)] = consts
    return recv, tainted_for, consts_for


def dotted(node) -> str | None:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def qualify(name: str, alias: dict[str, str]) -> str:
    head, _, rest = name.partition(".")
    if head in alias:
        return alias[head] + ("." + rest if rest else "")
    return name


def _const(node, consts=None):
    if isinstance(node, ast.Constant):
        return node.value
    if consts and isinstance(node, ast.Name) and node.id in consts:
        return consts[node.id]
    if consts and isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and not node.args \
            and not node.keywords and "()" + node.func.id in consts:
        return consts["()" + node.func.id]  # summary of a function that only returns a literal
    return _NOT_CONST


_NOT_CONST = object()


def _kw_ok(call: ast.Call, name: str, cond: dict, alias, consts=None) -> bool:
    kw = next((k for k in call.keywords if k.arg == name), None)
    op, val = next(iter(cond.items()))
    if kw is None and any(k.arg is None for k in call.keywords):  # **kwargs: can't know, don't claim
        return False
    if op == "missing":
        return kw is None
    if op == "equals":
        return kw is not None and _const(kw.value, consts) == val
    if op == "in":
        if kw is None:
            return False
        c = _const(kw.value, consts)
        if c is not _NOT_CONST:
            return c in val
        d = dotted(kw.value)
        return d is not None and qualify(d, alias) in val
    if op == "not_in":
        if kw is None:
            return True
        c = _const(kw.value, consts)
        if c is not _NOT_CONST:
            return c not in val
        d = dotted(kw.value)
        return d is None or qualify(d, alias) not in val
    return False


def _formatted(a) -> bool:
    if isinstance(a, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in a.values)
    if isinstance(a, ast.BinOp) and isinstance(a.op, (ast.Add, ast.Mod)):
        sides = (a.left, a.right)
        has_str = any(isinstance(x, ast.Constant) and isinstance(x.value, str) or isinstance(x, (ast.JoinedStr, ast.BinOp)) for x in sides)
        return has_str and any(_const(x) is _NOT_CONST for x in sides)
    if isinstance(a, ast.Call) and isinstance(a.func, ast.Attribute) and a.func.attr == "format" \
            and isinstance(a.func.value, ast.Constant) and isinstance(a.func.value.value, str):
        return bool(a.args or a.keywords)
    return False


def _arg_ok(call: ast.Call, idx: int, cond: dict, alias=None, tainted=frozenset(), consts=None) -> bool:
    if idx >= len(call.args) or isinstance(call.args[idx], ast.Starred):
        return False
    op, val = next(iter(cond.items()))
    c = _const(call.args[idx], consts)
    if op == "formatted":
        return _formatted(call.args[idx])
    if op == "tainted":
        a = call.args[idx]
        return bool(_names_in(a) & tainted) or _has_source(a, alias or {})
    if op == "non_constant":
        a = call.args[idx]
        if isinstance(a, ast.JoinedStr):  # f-string: non-constant only if it interpolates
            return any(isinstance(v, ast.FormattedValue) for v in a.values)
        return c is _NOT_CONST
    if op == "constant_in":
        return c is not _NOT_CONST and c in val
    return False


@dataclass
class Parsed:
    tree: ast.AST
    alias: dict
    lines: list
    calls: list
    recv: dict
    tainted: dict
    consts: dict


def parse(source: str, filename: str = "<src>") -> Parsed | None:
    try:
        tree = ast.parse(source, filename=filename)
    except (SyntaxError, ValueError):
        return None
    res = _Resolver()
    res.visit(tree)
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    recv, tainted, consts = _analyse(tree, res.alias)
    return Parsed(tree, res.alias, source.splitlines(), calls, recv, tainted, consts)


def call_name(node: ast.Call, pm: "Parsed") -> str | None:
    """Qualified name of a call, typing the receiver when its constructor is known."""
    if id(node) in pm.recv:
        return f"{pm.recv[id(node)]}.{node.func.attr}"
    name = dotted(node.func)
    return qualify(name, pm.alias) if name else None


def match_parsed(det: dict, pm: Parsed, filename: str = "<src>") -> list[Match]:
    if det.get("after") or det.get("lang") not in (None, "python"):
        return []  # lifecycle conditions are evaluated on Go/Java facts only
    wants = [det["call"]] if isinstance(det["call"], str) else det["call"]
    methods = {w for w in wants if w.startswith(".")}
    names = set(wants) - methods
    out = []
    for node in pm.calls:
        q = call_name(node, pm)
        if q is None:
            if not (methods and isinstance(node.func, ast.Attribute) and "." + node.func.attr in methods):
                continue
            q = "?." + node.func.attr
        elif q not in names:
            if not (methods and isinstance(node.func, ast.Attribute) and "." + node.func.attr in methods):
                continue
        cst = pm.consts.get(id(node))
        if not all(_kw_ok(node, k, c, pm.alias, cst) for k, c in (det.get("kwargs") or {}).items()):
            continue
        tnt = pm.tainted.get(id(node), frozenset())
        if not all(_arg_ok(node, int(i), c, pm.alias, tnt, cst) for i, c in (det.get("args") or {}).items()):
            continue
        if det.get("unguarded") and _guarded(node, det["unguarded"]["by"], pm):
            continue
        ln = node.lineno
        out.append(Match(filename, ln, q, pm.lines[ln - 1].strip()[:160] if 0 < ln <= len(pm.lines) else ""))
    return out


def _scopes(pm: "Parsed") -> dict:
    """id(call) -> the innermost function (or module) containing it, computed once per parse."""
    sc = getattr(pm, "_scopes", None)
    if sc is None:
        sc = {}
        def walk(node, scope):
            for ch in ast.iter_child_nodes(node):
                s2 = ch if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)) else scope
                if isinstance(ch, ast.Call):
                    sc[id(ch)] = s2
                walk(ch, s2)
        walk(pm.tree, pm.tree)
        object.__setattr__(pm, "_scopes", sc)
    return sc


def _is_guard(call: ast.Call, by: list[str], pm: "Parsed") -> bool:
    q = call_name(call, pm)
    if q and q in by:
        return True
    tail = "." + call.func.attr if isinstance(call.func, ast.Attribute) else (call.func.id if isinstance(call.func, ast.Name) else None)
    return bool(tail and (tail in by or tail.lstrip(".") in by))


def _enclosing(pm: "Parsed", node: ast.AST):
    """Innermost function containing node (or the module), found without caching anything on the parse."""
    best = pm.tree
    for f in ast.walk(pm.tree):
        if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)) and f.lineno <= node.lineno <= getattr(f, "end_lineno", f.lineno):
            if best is pm.tree or f.lineno >= best.lineno:
                best = f
    return best


def _calls_in_scope(scope):
    """Calls in a function (or module) body, not descending into nested functions or classes."""
    stack = list(ast.iter_child_nodes(scope))
    while stack:
        n = stack.pop()
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            continue
        if isinstance(n, ast.Call):
            yield n
        stack.extend(ast.iter_child_nodes(n))


def _guarded(sink: ast.Call, by: list[str], pm: "Parsed") -> bool:
    """A guard call earlier in the same function, or wrapping the sink's arguments, counts as a guard.
    Uses the per-parse scope index (bounded by the parse caches that hold parses)."""
    sc = _scopes(pm)
    scope = sc.get(id(sink))
    members = getattr(pm, "_members", None)
    if members is None:
        members = {}
        for c in pm.calls:
            members.setdefault(id(sc.get(id(c))), []).append(c)
        object.__setattr__(pm, "_members", members)
    gcache = getattr(pm, "_guards", None)
    if gcache is None:
        gcache = {}
        object.__setattr__(pm, "_guards", gcache)
    key = (id(scope), tuple(by))
    guards = gcache.get(key)
    if guards is None:
        guards = gcache[key] = [c for c in members.get(id(scope), ()) if _is_guard(c, by, pm)]
    if not guards:
        return False
    pos = (sink.lineno, sink.col_offset)
    if any((g.lineno, g.col_offset) < pos for g in guards if g is not sink):
        return True
    inside = {id(n) for n in ast.walk(sink) if n is not sink}
    return any(id(g) in inside for g in guards)


_PARSE_CACHE: "dict[tuple[int, str], Parsed | None]" = {}
_PARSE_CACHE_MAX = 16


def _parse_cached(source: str, filename: str):
    k = (hash(source), filename)
    if k in _PARSE_CACHE:
        pm = _PARSE_CACHE.pop(k)
        _PARSE_CACHE[k] = pm  # most recently used last
        return pm
    pm = parse(source, filename)
    _PARSE_CACHE[k] = pm
    if len(_PARSE_CACHE) > _PARSE_CACHE_MAX:
        _PARSE_CACHE.pop(next(iter(_PARSE_CACHE)))
    return pm


def match_source(det: dict, source: str, filename: str = "<src>") -> list[Match]:
    pm = _parse_cached(source, filename)
    return match_parsed(det, pm, filename) if pm else []
