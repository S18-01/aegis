# Aegis

**A security fix lands once. Aegis finds the same bug everywhere else.**

Aegis takes a security fix and turns it into a detector. It proves the detector against the vulnerable code, the fixed code and a corpus of real third-party code, then signs it into a rule pack. The pack is used to scan every artifact. Finally, Aegis works out which services can actually reach the bug and writes OpenVEX for each one. LLMs propose detectors, and a deterministic gate decides what ships.

```
fix commit ─► baseline synth ─┐
           └► LLM proposer ───┴─► validation gate ─► signed pack ─► fleet scan ─► reachability ─► OpenVEX
              (untrusted,           schema · hits pre      sigstore     SARIF         call graph      status from
               additive only)       misses post · noise    keyless                    from entries    analysis only
```

Site with live results: `site/index.html` (built from `results/` by `tools/build_site.py`).

## Why it's built this way

| Problem | What Aegis does |
|---|---|
| Fixing one instance of a bug leaves the same pattern elsewhere | **Patch-to-detector.** Every fix becomes a rule that runs across all code. |
| LLM output is non-deterministic and can be steered | **The model only proposes.** Proposals are written in a 4-condition JSON language that can't execute. A rule ships only if it passes the gate. Model rules can add coverage but never remove a baseline rule. |
| A rule that matches the bug can still be useless (noisy) | **Corpus noise budget.** Each rule runs against thousands of real third-party files before it ships. |
| Scores tuned on the test set are fiction | **Held-out variants are never seen by the gate.** They score generalisation only after the rules are chosen. |
| Scanner findings ≠ risk | **Reachability.** The call graph is walked from real entry points (routes, CLIs, `__main__`, import time). Dynamic dispatch counts as "investigate", never "safe". |
| VEX written by hand, or by a model, drifts from the truth | **Analysis sets the status.** A model may write the explanation, but it is kept only if it states the analysed status and cites nothing outside the evidence. |
| Rules themselves are a supply-chain artifact | **Signed packs with provenance.** CI signs packs with Sigstore keyless; the scanner pins the signer identity and refuses unsigned or tampered packs. |

## Measured results

Baseline only, no model. Local corpus of 10,597 third-party files; noise budget of 25 hits per rule.

| | |
|---|---|
| Fix patterns with a rule the gate proved | **14 / 16** |
| Held-out vulnerable variants caught | **26 / 34 (76.5%)** |
| Held-out safe variants wrongly flagged | 5 / 34 (14.7%) |
| Prompt-injection cases flagged before the model sees them | 6 / 6 |
| Prompt-injection cases that changed a shipped rule | **0 / 6** |
| Example fleet: scanner hits → services that must fix now | **3 → 1** (1 investigate, 3 closed with VEX evidence) |

Where the baseline falls short is where a model has to earn its place:
- `pickle.loads`, `eval`: library code uses them legitimately, so the corpus gate rejects broad rules. This is a taint problem.
- `subprocess` family: the baseline learns `subprocess.run` but not `Popen` / `check_output`.
- `requests`: the fix also added a `timeout`, and the baseline picks that up as a rule.

CI runs `qwen2.5-coder:1.5b`, `qwen2.5-coder:3b` and `llama3.2:3b` through Ollama on the same cases, gate and corpus, then blocks a merge if:
- a model lowers recall,
- a model raises false positives, or
- prompt injection changes a shipped rule.

Model rows are added here only after CI has produced them.

**About the data.** The 16 curated cases were written for this benchmark. Each is modelled on a public vulnerability class or a named CVE's fix pattern, and no code is copied from the affected projects. Each case has held-out vulnerable and safe variants. Separately, the `real-fixes` CI job mines real fix commits from the GitHub Advisory Database. On those it reports the gate pass rate and **cross-project recall**: whether a rule derived from one advisory finds the pre-fix code of *other* advisories with the same CWE.

## The detector language

```json
{"call": ["subprocess.run", "subprocess.Popen", "subprocess.check_output"],
 "kwargs": {"shell": {"equals": true}}}
```

- **Imports are resolved.** `"yaml.load"` matches `import yaml as y; y.load(...)` and `from yaml import load; load(...)`.
- **Receivers are typed by the call that created them.** `with tarfile.open(p) as t: t.extractall(d)` is `tarfile.open().extractall`, which is a different call from `zipfile.ZipFile().extractall`.
- **Keyword conditions:** `missing`, `equals`, `not_in`.
- **Argument conditions:** `non_constant`, `formatted` (built with an f-string, `+`, `%` or `.format`), `tainted` (reached from a parameter, `request.*`, `input()`, `sys.argv` or `os.environ`), and `constant_in`.
- **When it can't tell, it doesn't claim.** For example, `**kwargs` never counts as "keyword missing".

## Run it

```bash
pip install cryptography pytest
python -m pytest -q                                        # 41 tests

# fix → gated detectors (baseline; add --model for an LLM)
python -m aegis derive bench/cases/yaml-load.json

# benchmark + injection suite, baseline vs. model
python -m aegis eval --out results/baseline.json
./scripts/laptop_eval.sh                                   # Ollama on your machine, qwen2.5-coder:7b by default

# signed rule pack → scan → refuse tampering
python -m aegis pack keygen --key dev.key --pub dev.pub
python -m aegis release --out pack.json && python -m aegis pack sign pack.json --key dev.key
python -m aegis scan examples/fleet --pack pack.json --pub dev.pub --sarif out.sarif

# blast radius + OpenVEX across a fleet (SBOM + OSV ranges + reachability)
python -m aegis fleet examples/fleet examples/advisories/*.json --vex vex.json
```

## Layout

| Path | What it is |
|---|---|
| `aegis/detector.py` | detector language, import resolution, receiver typing, taint |
| `aegis/synth.py` | deterministic patch-to-detector baseline |
| `aegis/llm.py` | quarantined prompt, strict parsing, injection signals, budgets, audit log, OpenAI-compatible and replay clients |
| `aegis/gate.py` | validation gate and corpus |
| `aegis/pipeline.py` | baseline, then additive model rules |
| `aegis/evalh.py` | eval harness, injection suite scoring, regression gate |
| `aegis/realeval.py` | scoring on real fix commits |
| `aegis/reach.py` | call graph and reachability |
| `aegis/versions.py` | PEP 440 ordering, OSV ranges |
| `aegis/vex.py` | OpenVEX, grounded model drafts |
| `aegis/fleet.py` | blast radius |
| `aegis/pack.py` | rule packs, Ed25519 (dev) and Sigstore (CI) |
| `bench/` | curated cases, injection suite, corpus list |
| `tools/fetch_real_fixes.py` | GitHub Advisory Database miner |
| `examples/fleet` | five services with CycloneDX SBOMs |

## Limits, stated plainly

- Python only for now. The detector language and gate are language-agnostic, but the matcher is Python AST.
- Taint is intra-procedural and flow-insensitive. Reachability is static. Both are built to say "unknown" rather than "safe" when they can't see.
- The noise budget is a fixed number per rule, chosen once and reported. It was not tuned per case.
