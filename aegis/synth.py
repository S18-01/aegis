"""Deterministic patch-to-detector baseline (no model).

Given the vulnerable (pre-fix) and fixed (post-fix) code, find the call sites
the fix changed and emit every narrow detector that tells them apart:

  * a call that disappeared             -> that call (and: that call with a non-literal arg)
  * a keyword the fix added             -> keyword missing / keyword not the new value
  * a keyword whose literal changed     -> keyword equals the old literal
  * a risky literal keyword removed     -> keyword equals that literal
  * a positional arg made literal       -> that arg non-constant (e.g. SQL text built by formatting)

It does not choose. Candidates go to the validation gate, which keeps the ones
that hit pre-fix, miss post-fix and stay quiet on a real corpus, and ranks the
survivors. This is the floor every model is measured against: a model's
proposals go through the same gate and only count where they generalise
better on held-out variants.
"""
from __future__ import annotations

import ast

from .detector import _const, _formatted, _NOT_CONST, call_name, dotted, parse, qualify


def _is_dynamic(a) -> bool:
    if isinstance(a, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in a.values)
    return _const(a) is _NOT_CONST


def _calls(source: str):
    pm = parse(source)
    out = []
    for node in pm.calls:
        q = call_name(node, pm)
        if not q:
            continue
        raw = dotted(node.func) or ""
        head = raw.split(".")[0]
        typed = id(node) in pm.recv
        resolved = typed or head in pm.alias or (isinstance(node.func, ast.Name) and head in BUILTINS)
        method = "." + node.func.attr if isinstance(node.func, ast.Attribute) else None
        kws = {}
        for k in node.keywords:
            if k.arg:
                c = _const(k.value)
                if c is not _NOT_CONST:
                    kws[k.arg] = ("const", c)
                else:
                    d = dotted(k.value)
                    kws[k.arg] = ("name", qualify(d, pm.alias) if d else None)
        out.append({"pattern": q if resolved or not method else method, "kws": kws,
                    "args": [_is_dynamic(a) for a in node.args],
                    "fmt": [_formatted(a) for a in node.args]})
    return out


BUILTINS = set(dir(__import__("builtins")))


def candidates(pre: str, post: str, case_id: str = "case") -> list[dict]:
    before, after = _calls(pre), _calls(post)
    by_pat: dict[str, list[dict]] = {}
    for c in after:
        by_pat.setdefault(c["pattern"], []).append(c)
    out: list[dict] = []

    def add(d):
        if d not in out:
            out.append(d)

    for c in before:
        pat = c["pattern"]
        twins = by_pat.get(pat, [])
        if not twins:
            if not pat.startswith("."):
                add({"call": pat})
                if c["args"] and c["args"][0]:
                    add({"call": pat, "args": {"0": {"non_constant": True}}})
                    add({"call": pat, "args": {"0": {"tainted": True}}})
            continue
        for t in twins:
            for k, v in t["kws"].items():
                old = c["kws"].get(k)
                if old is None:
                    add({"call": pat, "kwargs": {k: {"missing": True}}})
                    if v[0] == "name" and v[1]:
                        add({"call": pat, "kwargs": {k: {"not_in": [v[1]]}}})
                    elif v[0] == "const":
                        add({"call": pat, "kwargs": {k: {"not_in": [v[1]]}}})
                elif old != v and old[0] == "const":
                    add({"call": pat, "kwargs": {k: {"equals": old[1]}}})
                elif old != v and v[0] == "name" and v[1]:
                    if old[0] == "name" and old[1]:
                        add({"call": pat, "kwargs": {k: {"in": [old[1]]}}})
                    add({"call": pat, "kwargs": {k: {"not_in": [v[1]]}}})
            for k, old in c["kws"].items():
                if k not in t["kws"] and old[0] == "const":
                    add({"call": pat, "kwargs": {k: {"equals": old[1]}}})
            for i, dyn in enumerate(c["args"]):
                if dyn and i < len(t["args"]) and not t["args"][i]:
                    add({"call": pat, "args": {str(i): {"non_constant": True}}})
                    if c["fmt"][i]:
                        add({"call": pat, "args": {str(i): {"formatted": True}}})
    for i, d in enumerate(out):
        d["id"] = f"AEG-{case_id}-B{i + 1}"
        d["title"] = f"Derived from fix: {d['call']}"
        d["source"] = "baseline"
    return out


# ---------- missing-guard rules (logic fixes) ----------

NOT_GUARDS = {"print", "str", "int", "float", "bool", "repr", "format", "isinstance", "super", "list", "dict", "set", "tuple",
              ".append", ".extend", ".format", ".get", ".items", ".keys", ".values", ".encode", ".decode", ".strip",
              ".split", ".lower", ".upper", ".debug", ".info", ".warning", ".error", ".exception", ".log", ".update",
              ".add", ".pop", ".setdefault", ".copy", ".join"}
GUARD_CAP = 10


def _fn_calls(pm):
    """qualified function name -> [(call node, name)] for every function in a parsed file."""
    from .detector import _scopes
    sc = _scopes(pm)
    names = {}
    for node in ast.walk(pm.tree):
        for ch in ast.iter_child_nodes(node):
            if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef)):
                names[id(ch)] = (names.get(id(node), "") + "." + ch.name).lstrip(".")
    out = {}
    for c in pm.calls:
        f = sc.get(id(c))
        if f is None or f is pm.tree or id(f) not in names:
            continue
        q = call_name(c, pm)
        n = q or ("." + c.func.attr if isinstance(c.func, ast.Attribute) else None)
        if n:
            out.setdefault(names[id(f)], []).append((c, n))
    return out


def guard_candidates(pre: str, post: str, case_id: str = "case") -> list[dict]:
    """A fix that adds a check before an existing call: rule = that call without that check.

    For each function in both versions: calls the fix added are guard candidates; calls present
    before and after the fix that run after (or wrap) an added call are sink candidates."""
    a, b = parse(pre), parse(post)
    if not a or not b:
        return []
    fa, fb = _fn_calls(a), _fn_calls(b)
    out = []
    for fn, post_calls in fb.items():
        pre_calls = fa.get(fn)
        if not pre_calls or len(post_calls) > 400:  # generated or giant functions: no meaningful guard diff
            continue
        from collections import Counter
        pre_names = {n for _, n in pre_calls}
        left = Counter(n for _, n in pre_calls)
        added = []
        for c, n in post_calls:
            if left[n] > 0:
                left[n] -= 1
            elif n not in NOT_GUARDS and n.split(".")[-1] not in ("debug", "info", "warning", "error"):
                added.append((c, n))
        if not added:
            continue
        first = min((c.lineno, c.col_offset) for c, _ in added)
        guards = list(dict.fromkeys(("." + n.rsplit(".", 1)[1]) if "()" in n else n for _, n in added))[:6]
        for c, n in post_calls:
            if n.startswith(".") or n not in pre_names or any(n == g for g in guards):
                continue
            sub = {id(x) for x in ast.walk(c)}
            wraps = any(id(g) in sub for g, _ in added)
            if (c.lineno, c.col_offset) <= first and not wraps:
                continue
            for g in guards:
                d = {"call": n, "unguarded": {"by": [g]}}
                if d not in out:
                    out.append(d)
            if len(out) >= GUARD_CAP:
                break
        if len(out) >= GUARD_CAP:
            break
    for i, d in enumerate(out):
        d["id"] = f"AEG-{case_id}-G{i + 1}"
        d["title"] = f"Derived from fix: {d['call']} without {d['unguarded']['by'][0]}"
        d["source"] = "baseline"
    return out
