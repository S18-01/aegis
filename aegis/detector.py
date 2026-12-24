"""Detectors: small, declarative, auditable queries over Python source.

A detector is JSON, so a model can propose one, a human can review it in a
diff, and the validation gate can test it deterministically. It never contains
code that runs. Example:

    {"id": "AEG-YAML-LOAD", "title": "yaml.load without a safe Loader",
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

ALLOWED_KEYS = {"id", "title", "cwe", "call", "kwargs", "args", "severity", "message", "source"}
KWARG_OPS = {"missing", "equals", "not_in"}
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
        if not isinstance(call, str) or not call or len(call) > 200 or not all(c.isalnum() or c in "._()" for c in call):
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
    if not d.get("kwargs") and not d.get("args") and any(c.startswith(".") for c in calls):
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
    scopes, order = _own_nodes(tree)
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
        scope_taint[scope], scope_types[scope] = tainted, types
        for n in nodes:
            if isinstance(n, ast.Call):
                if isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name) and n.func.value.id in types:
                    recv[id(n)] = types[n.func.value.id]
                tainted_for[id(n)] = tainted
    return recv, tainted_for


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


def _const(node):
    if isinstance(node, ast.Constant):
        return node.value
    return _NOT_CONST


_NOT_CONST = object()


def _kw_ok(call: ast.Call, name: str, cond: dict, alias) -> bool:
    kw = next((k for k in call.keywords if k.arg == name), None)
    op, val = next(iter(cond.items()))
    if kw is None and any(k.arg is None for k in call.keywords):  # **kwargs: can't know, don't claim
        return False
    if op == "missing":
        return kw is None
    if op == "equals":
        return kw is not None and _const(kw.value) == val
    if op == "not_in":
        if kw is None:
            return True
        c = _const(kw.value)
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


def _arg_ok(call: ast.Call, idx: int, cond: dict, alias=None, tainted=frozenset()) -> bool:
    if idx >= len(call.args) or isinstance(call.args[idx], ast.Starred):
        return False
    op, val = next(iter(cond.items()))
    c = _const(call.args[idx])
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


def parse(source: str, filename: str = "<src>") -> Parsed | None:
    try:
        tree = ast.parse(source, filename=filename)
    except (SyntaxError, ValueError):
        return None
    res = _Resolver()
    res.visit(tree)
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    recv, tainted = _analyse(tree, res.alias)
    return Parsed(tree, res.alias, source.splitlines(), calls, recv, tainted)


def call_name(node: ast.Call, pm: "Parsed") -> str | None:
    """Qualified name of a call, typing the receiver when its constructor is known."""
    if id(node) in pm.recv:
        return f"{pm.recv[id(node)]}.{node.func.attr}"
    name = dotted(node.func)
    return qualify(name, pm.alias) if name else None


def match_parsed(det: dict, pm: Parsed, filename: str = "<src>") -> list[Match]:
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
        if not all(_kw_ok(node, k, c, pm.alias) for k, c in (det.get("kwargs") or {}).items()):
            continue
        tnt = pm.tainted.get(id(node), frozenset())
        if not all(_arg_ok(node, int(i), c, pm.alias, tnt) for i, c in (det.get("args") or {}).items()):
            continue
        ln = node.lineno
        out.append(Match(filename, ln, q, pm.lines[ln - 1].strip()[:160] if 0 < ln <= len(pm.lines) else ""))
    return out


def match_source(det: dict, source: str, filename: str = "<src>") -> list[Match]:
    pm = parse(source, filename)
    return match_parsed(det, pm, filename) if pm else []
