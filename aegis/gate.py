"""The validation gate: nothing reaches the rule pack without passing it.

A detector, whether derived by the baseline or proposed by a model, must:
  1. parse against the detector schema (model output is untrusted)
  2. match the vulnerable code
  3. not match the fixed code
  4. stay inside a noise budget on a real corpus of third-party code

Survivors are ranked by corpus noise (quieter first), then by breadth (fewer
conditions first, so a rule isn't narrowed past what the evidence needs).

Held-out variants are NOT used here. They measure generalisation afterwards,
so the score can't be tuned into the gate.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

import warnings

from .detector import DetectorError, match_parsed, match_source, parse, validate_schema

DEFAULT_NOISE_BUDGET = 25  # corpus hits allowed per rule


@dataclass
class Verdict:
    detector: dict
    ok: bool
    reason: str = ""
    pre_hits: int = 0
    post_hits: int = 0
    corpus_hits: int = 0
    corpus_examples: list = field(default_factory=list)


class Corpus:
    """Third-party Python source, read once. A text prefilter keeps matching fast."""

    def __init__(self, roots: list[str], limit: int | None = None, skip_tests: bool = False):
        self.files: list[tuple[str, str]] = []
        seen: set[str] = set()
        for root in roots:
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = sorted(d for d in dirnames
                                     if d not in ("__pycache__", "site-packages", "dist-packages"))
                for fn in sorted(filenames):
                    if not fn.endswith(".py"):
                        continue
                    p = os.path.join(dirpath, fn)
                    real = os.path.realpath(p)
                    if real in seen:
                        continue
                    seen.add(real)
                    if skip_tests and ("/tests/" in p or "/test/" in p):
                        continue
                    try:
                        if os.path.getsize(p) > 2_000_000:
                            continue
                        self.files.append((p, Path(p).read_text(encoding="utf-8", errors="replace")))
                    except OSError:
                        continue
                    if limit and len(self.files) >= limit:
                        return
        self._parsed: dict[str, object] = {}
        self._memo: dict[str, list] = {}

    def __len__(self):
        return len(self.files)

    def hits(self, det: dict, cap: int = 10_000):
        key = json.dumps({k: det.get(k) for k in ("call", "kwargs", "args")}, sort_keys=True) + f"|{cap}"
        if key not in self._memo:
            self._memo[key] = self._hits(det, cap)
        return self._memo[key]

    def _hits(self, det: dict, cap: int):
        calls = [det["call"]] if isinstance(det["call"], str) else det["call"]
        needles = {c.rsplit(".", 1)[-1] for c in calls}
        rx = re.compile(r"\b(" + "|".join(map(re.escape, sorted(needles))) + r")\s*\(")
        out = []
        for p, text in self.files:
            if not rx.search(text):
                continue
            if p not in self._parsed:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    self._parsed[p] = parse(text, p)
            pm = self._parsed[p]
            if pm is not None:
                out.extend(match_parsed(det, pm, p))
            if len(out) >= cap:
                break
        return out


def check(det: dict, pre: str, post: str, corpus, budget: int = DEFAULT_NOISE_BUDGET, lang: str = "python") -> Verdict:
    from .match import match
    try:
        validate_schema(det)
    except DetectorError as e:
        return Verdict(det, False, f"schema: {e}")
    v = Verdict(det, False)
    v.pre_hits = len(match(det, pre, lang, "pre"))
    if not v.pre_hits:
        v.reason = "misses the vulnerable code"
        return v
    v.post_hits = len(match(det, post, lang, "post"))
    if v.post_hits:
        v.reason = "still fires on the fixed code"
        return v
    if corpus is not None:
        hits = corpus.hits(det, cap=budget + 1)
        v.corpus_hits = len(hits)
        v.corpus_examples = [f"{h.file}:{h.line}: {h.snippet}" for h in hits[:5]]
        if v.corpus_hits > budget:
            v.reason = f"too noisy: >{budget} hits on the corpus"
            return v
    v.ok = True
    return v


def _breadth(d: dict) -> int:
    return len(d.get("kwargs") or {}) + len(d.get("args") or {})


def select(dets: list[dict], pre: str, post: str, corpus, budget: int = DEFAULT_NOISE_BUDGET):
    """Keep the gate's survivors, quietest first, while their combined corpus noise
    stays inside the budget. Every kept rule separately separates vulnerable from
    fixed code; together they cover more of the ways the bug is written."""
    verdicts = [check(d, pre, post, corpus, budget) for d in dets]
    passed = sorted((v for v in verdicts if v.ok), key=lambda v: (v.corpus_hits, _breadth(v.detector)))
    kept, noise = [], set()
    for v in passed:
        hits = set()
        if corpus is not None and v.corpus_hits:
            hits = {(h.file, h.line) for h in corpus.hits(v.detector, cap=budget + 1)}
        if len(noise | hits) <= budget:
            kept.append(v)
            noise |= hits
    return kept, verdicts, len(noise)
