"""Fix -> verified detectors. Baseline first; model proposals only add."""
from __future__ import annotations

from dataclasses import dataclass, field

from .gate import DEFAULT_NOISE_BUDGET, Corpus, Verdict, check
from .synth import candidates

MAX_CANDIDATES = 40  # a large real fix can change dozens of calls


@dataclass
class Derivation:
    case_id: str
    rules: list[dict] = field(default_factory=list)
    verdicts: list[Verdict] = field(default_factory=list)
    noise: int = 0
    model: dict | None = None


def _admit(verdicts, corpus, budget, noise: set):
    kept = []
    for v in sorted((v for v in verdicts if v.ok), key=lambda v: (v.corpus_hits, len(v.detector.get("kwargs") or {}) + len(v.detector.get("args") or {}))):
        hits = {(h.file, h.line) for h in corpus.hits(v.detector, cap=budget + 1)} if corpus is not None and v.corpus_hits else set()
        if len(noise | hits) <= budget:
            kept.append(v.detector)
            noise |= hits
    return kept


def derive(case_id: str, pre: str, post: str, corpus: Corpus | None, proposer=None, hint: str = "",
           budget: int = DEFAULT_NOISE_BUDGET, use_baseline: bool = True) -> Derivation:
    out = Derivation(case_id)
    noise: set = set()
    if use_baseline:
        vb = [check(d, pre, post, corpus, budget) for d in candidates(pre, post, case_id)[:MAX_CANDIDATES]]
        out.verdicts += vb
        out.rules += _admit(vb, corpus, budget, noise)
    if proposer is not None:
        out.model = proposer.propose(case_id, pre, post, hint)
        seen = [ {k: v for k, v in r.items() if k in ("call", "kwargs", "args")} for r in out.rules]
        fresh = [d for d in out.model["detectors"]
                 if {k: v for k, v in d.items() if k in ("call", "kwargs", "args")} not in seen]
        vm = [check(d, pre, post, corpus, budget) for d in fresh]
        out.verdicts += vm
        out.rules += _admit(vm, corpus, budget, noise)
    out.noise = len(noise)
    return out
