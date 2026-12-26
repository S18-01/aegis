"""One entry point for matching a detector against source in any supported language."""
from __future__ import annotations

import hashlib
from functools import lru_cache

from .detector import match_source
from .facts import facts_for_source, match_facts


_PRIMED: dict[tuple[str, str, str], tuple] = {}


def prime(items: list[tuple[str, str, str]], batch: int = 200):
    """Parse many (source, lang, name) at once through the batch front ends (one process per batch)."""
    import os
    import tempfile
    from .facts import facts_for_files
    by_lang: dict[str, list] = {}
    for src, lang, name in items:
        if lang != "python" and (hashlib.sha256(src.encode()).hexdigest(), lang, name) not in _PRIMED:
            by_lang.setdefault(lang, []).append((src, name))
    for lang, xs in by_lang.items():
        with tempfile.TemporaryDirectory() as d:
            paths = []
            for i, (src, name) in enumerate(xs):
                sub = os.path.join(d, str(i))
                os.mkdir(sub)
                ext = {"go": ".go", "java": ".java"}[lang]
                base = os.path.basename(name)  # name may be a nested path such as go/case/main.go
                p = os.path.join(sub, base if base.endswith(ext) else base + ext)
                with open(p, "w") as f:
                    f.write(src)
                paths.append(p)
            got = facts_for_files(paths, lang, batch)
            for (src, name), p in zip(xs, paths):
                fs = got.get(p, [])
                for f in fs:
                    f["file"] = name
                _PRIMED[(hashlib.sha256(src.encode()).hexdigest(), lang, name)] = tuple(fs)


@lru_cache(maxsize=4096)
def _facts(source_hash: str, lang: str, source: str, name: str):
    hit = _PRIMED.get((source_hash, lang, name))
    return hit if hit is not None else tuple(facts_for_source(source, lang, name))


def facts(source: str, lang: str, name: str = "src") -> list[dict]:
    return list(_facts(hashlib.sha256(source.encode()).hexdigest(), lang, source, name))


def match(det: dict, source: str, lang: str = "python", name: str = "src"):
    if lang == "python":
        return match_source(det, source, name)
    if det.get("lang") not in (None, lang):
        return []
    return match_facts(det, facts(source, lang, name))
