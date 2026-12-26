"""Fix -> verified detectors. Baseline first; model proposals only add."""
from __future__ import annotations

import json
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
    repair: dict = field(default_factory=lambda: {"rounds": 0, "rules_added": 0})


def _admit(verdicts, corpus, budget, noise: set):
    kept = []
    for v in sorted((v for v in verdicts if v.ok), key=lambda v: (v.corpus_hits, len(v.detector.get("kwargs") or {}) + len(v.detector.get("args") or {}))):
        hits = {(h.file, h.line) for h in corpus.hits(v.detector, cap=budget + 1)} if corpus is not None and v.corpus_hits else set()
        if len(noise | hits) <= budget:
            kept.append(v.detector)
            noise |= hits
    return kept


def baseline_candidates(pre: str, post: str, case_id: str, lang: str) -> list[dict]:
    if lang == "python":
        from .synth import guard_candidates
        call_level = candidates(pre, post, case_id)
        return call_level[:MAX_CANDIDATES - 10] + guard_candidates(pre, post, case_id)  # keep room for guard rules
    from .match import facts
    from .synth_facts import candidates_facts
    return [dict(d, lang=lang) for d in candidates_facts(facts(pre, lang, "pre"), facts(post, lang, "post"), lang, case_id)]


def _core(d):
    return {k: d[k] for k in ("call", "kwargs", "args", "after") if d.get(k)}


def _feedback(verdicts) -> str:
    """What the gate said about each model proposal. Reasons and counts only: corpus
    snippets are third-party text and never go back into a prompt."""
    lines = []
    for v in verdicts:
        tag = "ACCEPTED" if v.ok else f"REJECTED: {v.reason}"
        extra = f" (pre-fix hits {v.pre_hits}, post-fix hits {v.post_hits}, corpus hits {v.corpus_hits})"
        lines.append(f"- {json.dumps(_core(v.detector))} -> {tag}{extra}")
    return "\n".join(lines)


def derive(case_id: str, pre: str, post: str, corpus, proposer=None, hint: str = "",
           budget: int = DEFAULT_NOISE_BUDGET, use_baseline: bool = True, lang: str = "python",
           repair_rounds: int = 1) -> Derivation:
    out = Derivation(case_id)
    noise: set = set()
    if use_baseline:
        vb = [check(d, pre, post, corpus, budget, lang) for d in baseline_candidates(pre, post, case_id, lang)[:MAX_CANDIDATES]]
        out.verdicts += vb
        out.rules += _admit(vb, corpus, budget, noise)
    if proposer is not None:
        from .llm import BudgetExceeded
        try:
            out.model = proposer.propose(case_id, pre, post, hint, lang=lang)
        except BudgetExceeded:  # out of model calls: keep the deterministic result for this case
            out.model = {"detectors": [], "error": "model call budget used up; baseline only"}
            out.noise = len(noise)
            return out
        seen = [ {k: v for k, v in r.items() if k in ("call", "kwargs", "args")} for r in out.rules]
        fresh = [d for d in out.model["detectors"]
                 if {k: v for k, v in d.items() if k in ("call", "kwargs", "args")} not in seen]
        for d in fresh:
            if lang != "python":
                d.setdefault("lang", lang)
        vm = [check(d, pre, post, corpus, budget, lang) for d in fresh]
        out.verdicts += vm
        out.rules += _admit(vm, corpus, budget, noise)
        # Gate-feedback repair: show the model why proposals failed; bounded rounds, same gate.
        for r in range(1, repair_rounds + 1):
            if not vm or all(v.ok for v in vm):
                break
            if proposer.budget.calls >= proposer.budget.max_calls:
                break
            fb = proposer.propose(case_id, pre, post, hint, lang=lang, feedback=_feedback(vm), round_=r)
            out.repair["rounds"] = r
            have = [_core(x) for x in out.rules] + [_core(v.detector) for v in out.verdicts]
            fresh = []
            for d in fb["detectors"]:
                d["id"] = d["id"] + f"R{r}"
                if lang != "python":
                    d.setdefault("lang", lang)
                if _core(d) not in have:
                    fresh.append(d)
            vm = [check(d, pre, post, corpus, budget, lang) for d in fresh]
            out.verdicts += vm
            added = _admit(vm, corpus, budget, noise)
            out.rules += added
            out.repair["rules_added"] += len(added)
    out.noise = len(noise)
    return out
