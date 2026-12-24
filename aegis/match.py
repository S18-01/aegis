"""One entry point for matching a detector against source in any supported language."""
from __future__ import annotations

import hashlib
from functools import lru_cache

from .detector import match_source
from .facts import facts_for_source, match_facts


@lru_cache(maxsize=4096)
def _facts(source_hash: str, lang: str, source: str, name: str):
    return tuple(facts_for_source(source, lang, name))


def facts(source: str, lang: str, name: str = "src") -> list[dict]:
    return list(_facts(hashlib.sha256(source.encode()).hexdigest(), lang, source, name))


def match(det: dict, source: str, lang: str = "python", name: str = "src"):
    if lang == "python":
        return match_source(det, source, name)
    if det.get("lang") not in (None, lang):
        return []
    return match_facts(det, facts(source, lang, name))
