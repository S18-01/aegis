"""Enough PEP 440 to evaluate OSV ranges for PyPI. No dependencies.

Handles release segments, pre/post/dev releases, epochs and local versions
(ignored for ordering, as pip does for range checks). Anything unparseable
compares as unknown, and callers treat unknown as "may be affected".
"""
from __future__ import annotations

import re

_RX = re.compile(
    r"^\s*v?(?:(?P<epoch>\d+)!)?(?P<rel>\d+(?:\.\d+)*)"
    r"(?:[-_.]?(?P<pre_l>a|alpha|b|beta|c|rc|pre|preview)[-_.]?(?P<pre_n>\d*))?"
    r"(?:-(?P<post_n1>\d+)|[-_.]?(?:post|rev|r)[-_.]?(?P<post_n2>\d*))?"
    r"(?:[-_.]?dev[-_.]?(?P<dev_n>\d*))?(?:\+[a-z0-9.]+)?\s*$", re.I)
_PRE = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}
INF = float("inf")


def parse(v: str):
    m = _RX.match(v or "")
    if not m:
        return None
    rel = tuple(int(x) for x in m.group("rel").split("."))
    while len(rel) > 1 and rel[-1] == 0:
        rel = rel[:-1]
    pre = (_PRE[m.group("pre_l").lower()], int(m.group("pre_n") or 0)) if m.group("pre_l") else None
    post_s = m.group("post_n1") or m.group("post_n2")
    post = int(post_s or 0) if (m.group("post_n1") is not None or m.group("post_n2") is not None) else None
    dev = int(m.group("dev_n") or 0) if m.group("dev_n") is not None else None
    # Sort key per PEP 440: dev-only releases sort before pre-releases of the same version.
    pre_k = pre if pre else ((-1, 0) if dev is not None and post is None else (INF, 0))
    post_k = post if post is not None else -1
    dev_k = dev if dev is not None else INF
    return (int(m.group("epoch") or 0), rel, pre_k, post_k, dev_k)


def cmp(a: str, b: str) -> int | None:
    pa, pb = parse(a), parse(b)
    if pa is None or pb is None:
        return None
    pad = max(len(pa[1]), len(pb[1]))
    ka = (pa[0], pa[1] + (0,) * (pad - len(pa[1]))) + pa[2:]
    kb = (pb[0], pb[1] + (0,) * (pad - len(pb[1]))) + pb[2:]
    return (ka > kb) - (ka < kb)


def osv_affected(version: str, affected: dict) -> bool | None:
    """True/False if `version` is in this OSV `affected[]` entry; None if unknown."""
    if version in (affected.get("versions") or []):
        return True
    ranges = [r for r in affected.get("ranges") or [] if r.get("type") in ("ECOSYSTEM", "SEMVER")]
    if not ranges:
        return False if affected.get("versions") else None
    unknown = False
    for r in ranges:
        events = r.get("events") or []
        state = False
        for e in sorted(events, key=lambda e: _event_key(e)):
            if "introduced" in e:
                c = 1 if e["introduced"] == "0" else cmp(version, e["introduced"])
                if c is None:
                    unknown = True
                elif c >= 0:
                    state = True
            elif "fixed" in e:
                c = cmp(version, e["fixed"])
                if c is None:
                    unknown = True
                elif c >= 0:
                    state = False
            elif "last_affected" in e:
                c = cmp(version, e["last_affected"])
                if c is None:
                    unknown = True
                elif c > 0:
                    state = False
        if state:
            return True
    return None if unknown else False


def _event_key(e):
    v = e.get("introduced") or e.get("fixed") or e.get("last_affected") or "0"
    p = parse(v) if v != "0" else (0, (0,), (-INF, 0), -1, -INF)
    return p or (0, (0,), (-INF, 0), -1, -INF)
