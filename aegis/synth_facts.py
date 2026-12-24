"""Patch-to-detector baseline over call facts (Go, Java). Same rules as the
Python synthesizer, plus one that needs facts: a fix that adds a call on the
object (dbf.setFeature(...)) yields `after: {missing_call: ".setFeature"}`."""
from __future__ import annotations

import re

GO_STD = set("""archive bufio bytes cmp compress container context crypto database debug embed encoding errors
expvar flag fmt go hash html image index io iter log maps math mime net os path plugin reflect regexp runtime
slices sort strconv strings sync syscall testing text time unicode unique unsafe""".split())
JAVA_FQN = re.compile(r"^[a-z][\w]*(\.[a-z][\w]*)*\.[A-Z]")


def resolved(callee: str, lang: str) -> bool:
    if lang == "go":
        return "/" in callee or callee.split(".")[0].split("(")[0] in GO_STD
    return bool(JAVA_FQN.match(callee))


def _pattern(f, lang):
    if resolved(f["callee"], lang) or not f.get("method"):
        return f["callee"]
    return "." + f["method"]


def _key(v):
    if v.get("is_const"):
        return ("const", v.get("const"))
    if v.get("name"):
        return ("name", v["name"])
    return ("dyn", bool(v.get("formatted")), bool(v.get("tainted")))


def candidates_facts(pre: list[dict], post: list[dict], lang: str, case_id: str = "case") -> list[dict]:
    pre = [f for f in pre if "callee" in f]
    post = [f for f in post if "callee" in f]
    by_pat: dict[str, list[dict]] = {}
    for f in post:
        by_pat.setdefault(_pattern(f, lang), []).append(f)
    out: list[dict] = []

    def add(d):
        if d not in out:
            out.append(d)

    for f in pre:
        pat = _pattern(f, lang)
        twins = by_pat.get(pat, [])
        args = f.get("args") or []
        if not twins:
            if not pat.startswith("."):
                add({"call": pat})
                for i, a in enumerate(args):
                    if not a.get("is_const"):
                        if a.get("formatted"):
                            add({"call": pat, "args": {str(i): {"formatted": True}}})
                        if a.get("tainted"):
                            add({"call": pat, "args": {str(i): {"tainted": True}}})
                for i, a in enumerate(args):
                    if a.get("is_const") and isinstance(a.get("const"), (str, int, bool)):
                        add({"call": pat, "args": {str(i): {"constant_in": [a["const"]]}}})
            continue
        for t in twins:
            tk, fk = t.get("kwargs") or {}, f.get("kwargs") or {}
            for k, v in tk.items():
                old = fk.get(k)
                if old is None:
                    add({"call": pat, "kwargs": {k: {"missing": True}}})
                    if v.get("is_const") and "const" in v:  # a constant the front end couldn't fold has no value
                        add({"call": pat, "kwargs": {k: {"not_in": [v["const"]]}}})
                    elif v.get("name"):
                        add({"call": pat, "kwargs": {k: {"not_in": [v["name"]]}}})
                elif _key(old) != _key(v) and old.get("is_const") and "const" in old:
                    add({"call": pat, "kwargs": {k: {"equals": old["const"]}}})
                elif _key(old) != _key(v) and old.get("name"):
                    add({"call": pat, "kwargs": {k: {"in": [old["name"]]}}})
            for k, old in fk.items():
                if k not in tk and old.get("is_const") and "const" in old:
                    add({"call": pat, "kwargs": {k: {"equals": old["const"]}}})
            targs = t.get("args") or []
            for i, a in enumerate(args):
                if i >= len(targs) or _key(a) == _key(targs[i]):
                    continue
                if a.get("is_const") and isinstance(a.get("const"), (str, int, bool)):
                    add({"call": pat, "args": {str(i): {"constant_in": [a["const"]]}}})
                elif not a.get("is_const") and targs[i].get("is_const"):
                    add({"call": pat, "args": {str(i): {"non_constant": True}}})
                    if a.get("formatted"):
                        add({"call": pat, "args": {str(i): {"formatted": True}}})
            if f.get("bound_to") and t.get("bound_to"):
                for m in set(t.get("later_calls") or []) - set(f.get("later_calls") or []):
                    add({"call": pat, "after": {"missing_call": m}})
    for i, d in enumerate(out):
        d["id"] = f"AEG-{case_id}-B{i + 1}"
        d["title"] = f"Derived from fix: {d['call']}"
        d["source"] = "baseline"
    return out
