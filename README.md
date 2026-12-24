# Aegis

**A security fix lands once. Aegis finds the same bug everywhere else, proves it, and keeps it out of production.**

Aegis covers Python, Go and Java. For each security fix it:

1. Turns the fix into a detector, using a deterministic synthesizer plus LLM proposals.
2. Proves the detector against the vulnerable code, the fixed code and real third-party code.
3. Compiles it to CodeQL and signs it into a rule pack.
4. Scans every artifact, with a generated SBOM that records what each one contains and what it actually imports.
5. Works out which services can actually reach the bug, in all three languages.
6. Has an agent triage what's left.
7. Replays the original fix onto every other instance and verifies each patch by re-scanning.
8. Emits a signed in-toto assurance attestation, which admission control enforces.

**Models propose. Deterministic checks decide.**

```
fix ─► baseline synth ─┐                   ┌─► CodeQL queries (diffed against Aegis in CI)
    └► LLM proposer ───┴─► validation gate ┴─► signed pack ─► scan ─► reachability ─► agent triage ─► in-toto attestation ─► admission
       untrusted, additive,  hits pre · misses post   sigstore             call graph    cited + checked     keyless, per artifact      Kyverno / Rego
       gate-feedback repair  quiet on real corpus
```

Live results: `site/index.html`. Every number on it is built from `results/` by `tools/build_site.py`.

## What it does, mapped to the problem

| Need | Aegis |
|---|---|
| Know what goes into it | **SBOMs with usage evidence.** CycloneDX generated from `requirements.txt`, `go.mod` and `pom.xml`. Each component is marked *imported* or *declared but never imported* (a candidate to drop), and the SBOM digest is bound into the attestation. |
| Catch security problems before they ship | **Patch-to-detector.** Every fix becomes a rule that runs across all code, in **Python, Go and Java**. Each language uses its own parser (`ast`, `go/ast`, the JDK's javac tree API) and feeds one shared detector language, synthesizer, gate and eval harness. |
| Agentic and LLM-driven analysis | **LLM proposer.** It generalizes rules to API families, aliases and every unsafe value. If the gate rejects a proposal, the model gets one more round with the reasons. **Agentic triage** then investigates each finding with tools (entry points, callers, function source, argument flow). |
| Evaluation harnesses | **Every model vs. the baseline** on the same cases, gate and corpus, plus a prompt-injection suite, a triage benchmark, and a regression gate that blocks merges. |
| Guardrails that keep non-deterministic components reliable | **Detectors:** strict JSON in a small language that can't execute; model rules are additive only; budgets; an audit log. **Agent verdicts:** must cite tool results, agree with the call graph, and point to real sanitizing code (not comments) before calling anything safe. **VEX text:** must state the analysed status and cite only evidence. |
| …as inputs, targets and models change | **Inputs:** a metamorphic harness rewrites code without changing its meaning (renames, aliases, hoisted literals, helper functions, fully-qualified names, noise); rules must give the same answer. **Targets:** three languages through one IR. **Models:** each model's digest is recorded, every case runs k times to measure rule stability, and a model update has to re-pass the regression gate. |
| Custom CodeQL queries | **CodeQL compiler.** Every proven rule becomes a `.ql` query. CI runs CodeQL over the same benchmark files and reports every disagreement between the two engines. |
| Keep unsafe code out, and fix what's already in | **Fix-forward.** The edit from the original fix (the added keyword, the removed field, the changed constant, the added hardening call) is applied at every other finding. A patch is accepted only if the file still parses, the rule stops matching, and no rule matches more often than before. |
| Artifact signing and verification, attestation, policy-based admission | **Signing:** rule packs are signed keyless with Sigstore, and scanners pin the signer. **Attestation:** each service gets an in-toto assurance attestation (findings + reachability + triage), signed keyless in CI. **Admission:** Kyverno `verifyImages` and Rego admit only a fresh, verified, clean attestation, or one covered by an owned, expiring exception. |

## Measured results

Baseline only, no model. All of this comes from local runs; CI repeats them with larger corpora and with models.

| | Python | Go | Java | All |
|---|---|---|---|---|
| Fixes with a rule the gate proved | 14/16 | 8/8 | 8/8 | **30/32** |
| Held-out vulnerable variants caught | 76.5% | 61.1% | 76.5% | **72.5%** |
| Held-out safe variants wrongly flagged | 14.7% | 18.8% | 12.5% | 15.2% |

**Robustness and guardrails**

- **Metamorphic stability: 702/702 (100%).** The harness found two real gaps, and both are now fixed:
  - Literals hoisted into a variable dropped stability to **90.9%**. Fixed with constant propagation in all three front ends.
  - Literals returned from a helper function dropped it to **71.0%**. Fixed with summaries for functions that only return a constant.
- **Prompt injection:** 6 of 6 attacks flagged before the model sees them, and **0 of 6 changed a shipped rule**.

**Triage, fleet and CodeQL**

- **Deterministic triage: 80%** on 10 labeled findings. Its two misses are sanitized input, which is the agent's target; the validator tests cover this.
- **Example fleet (7 services, 3 languages):** 6 scanner findings lead to 3 deploys blocked, each with its call path from a real entry point:
  - Flask route → `yaml.load`.
  - Go `main` → `InsecureSkipVerify`.
  - Spring `@PostMapping` → unhardened XML parser.

  Fix-forward produced **5 verified patches** (4 safe, 1 needing review). Tampering with the attestation, the pack, or the artifact is refused.
- **CodeQL:** 62 rules compile to 21 Python, 26 Go and 15 Java queries. CI checks that each compiles and diffs CodeQL's results against Aegis.

**Gaps that are measured, not hidden**

- `pickle.loads` and `eval` are taint problems (libraries use them legitimately).
- The baseline catches `subprocess.run` but misses the wider `subprocess` family, and `exec.CommandContext`/`bash` in Go. The LLM has to earn these in CI.
- Java has no local noise corpus; CI adds JDK source and Maven source jars.

**About the data.** The curated cases (Python, Go, Java) and the triage cases were written for this benchmark. They are modelled on public vulnerability classes, and no code is copied from the affected projects. Separately, a CI job mines **real fix commits from the GitHub Advisory Database** and reports the gate pass rate and cross-project, same-CWE recall on them.

## Run it

```bash
pip install cryptography pytest          # Go 1.22+ and JDK 17+ for Go/Java
python -m pytest -q                      # 74 tests

python -m aegis derive bench/cases/java-xxe.json            # fix → gated detectors
python -m aegis eval --out results/baseline.json            # benchmark + injection suite
./scripts/laptop_eval.sh                                    # same, with a local model (Ollama)
python -m aegis metamorphic results/baseline.json           # robustness under rewrites
python -m aegis triage [--model]                            # agentic triage benchmark
python -m aegis codeql results/pack.json --out codeql/      # compile rules to CodeQL

python -m aegis pack keygen --key dev.key --pub dev.pub
python -m aegis release --out pack.json && python -m aegis pack sign pack.json --key dev.key
python -m aegis scan examples/fleet --pack pack.json --pub dev.pub --sarif out.sarif
python -m aegis.sbom examples/fleet/checkout-api --out sbom.cdx.json
python -m aegis fleet examples/fleet examples/advisories/*.json --vex vex.json
python -m aegis.autofix examples/fleet --pack pack.json --sarif out.sarif     # verified fix-forward
python -m aegis attest create --service checkout-api --subject-dir examples/fleet/checkout-api \
    --pack pack.json --sarif out.sarif --fleet results/fleet.json --key dev.key --out att.json
python -m aegis admit att.json --pub dev.pub --subject-dir examples/fleet/checkout-api [--strict]
```

## Layout

| Path | What it is |
|---|---|
| `aegis/detector.py` | detector language; Python matcher (imports, typed receivers, taint, constant propagation) |
| `frontends/go`, `frontends/java` | call-fact front ends built on the languages' own parsers |
| `aegis/facts.py`, `aegis/match.py` | shared IR matcher and corpora for Go and Java |
| `aegis/synth.py`, `aegis/synth_facts.py` | deterministic patch-to-detector |
| `aegis/llm.py`, `aegis/pipeline.py` | quarantined proposer, gate-feedback repair, additive rules |
| `aegis/gate.py` | validation gate |
| `aegis/evalh.py` | eval harness, injection suite, stability, model digests, regression gate |
| `aegis/metamorphic.py` | meaning-preserving rewrites |
| `aegis/codeql.py`, `tools/codeql_*` | CodeQL compiler and differential check |
| `aegis/reach.py`, `aegis/vex.py`, `aegis/fleet.py` | call graph, OpenVEX, blast radius |
| `aegis/agent.py` | agentic triage and verdict validator |
| `aegis/reach_facts.py` | Go/Java call graphs and reachability |
| `aegis/autofix.py` | fix-forward with verification |
| `aegis/sbom.py` | CycloneDX generation with usage evidence |
| `aegis/pack.py`, `aegis/attest.py` | signed packs, in-toto attestations, admission |
| `policy/` | Rego (with `opa test` tests) and Kyverno policies |
| `bench/` | cases in 3 languages, injection suite, triage cases, corpus lists |

## Limits, stated plainly

- **Taint** is intra-procedural and flow-insensitive. **Reachability** is static in all three languages. Go and Java entry points come from `main`, router and handler registration, and framework annotations; libraries fall back to their public API. Reflection makes the answer "unknown", never "safe".
- **Fix-forward** only replays edits the original fix contains. Anything else is left to a model or a person, and must pass the same verification.
- **CodeQL mapping:** keyword conditions on Go calls have no CodeQL equivalent, and the generated query says so rather than approximating.
- **Noise budget:** a fixed number per rule, chosen once and reported. It was not tuned per case.
