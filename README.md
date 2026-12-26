# Variantry

[![CI](https://github.com/S18-01/Variantry/actions/workflows/ci.yml/badge.svg)](https://github.com/S18-01/Variantry/actions/workflows/ci.yml) · **[Live site](https://variantry.pages.dev/)** · **[Live lab](https://variantry.pages.dev/lab.html)**

**A security fix lands once. Variantry's LLM agents find the same bug everywhere else, deterministic checks prove every answer, and nothing unproven reaches production.**

**Live:** [overview](https://variantry.pages.dev/) · [**lab: run the engine in your browser**](https://variantry.pages.dev/lab.html) (Cloudflare Pages, deployed from `public/` on every push; rebuild it with `tools/build_public.sh`). The lab loads Variantry's own Python modules into WebAssembly (Pyodide): turn a fix into gated rules and scan code with them, screen prompt injection, tamper with signed SLSA provenance and watch verification fail, and ask which services ship a package. Nothing is sent to a server.

## The LLM agents, and what checks each one

| Agent | What the model does | What proves it | Baseline it's scored against |
|---|---|---|---|
| **Rule writer** (`variantry/llm.py`) | Reads a fix diff and writes detectors for the whole API family and every unsafe value. For logic bugs it writes **missing-guard rules**: the sink without the check the fix added, plus every equivalent check. | Validation gate: hits the vulnerable code, misses the fix, quiet on a real corpus. Strict JSON, a language that can't execute, nonce-fenced input, additive only. | Deterministic synthesizer on the same cases (curated + 943 real advisories) |
| **Vulnerable-API mapper** (`variantry/symbols.py`) | Advisories name a package, not functions. The model reads the real fix commit and picks which public functions expose the bug. | It may only choose candidates that have a verified call path to a function the fix changed, or symbols that exist in the package; invented names are dropped. Only a validated answer can turn a candidate path into "exposed". | Deterministic lift through the package call graph |
| **Triage agent** (`variantry/agent.py`) | Investigates findings with tools: entry points, callers, function source, argument flow. | Must cite tool output, agree with the call graph, and point to real sanitizing code before calling anything safe. | Deterministic reachability verdicts |
| **Ask router** (`variantry/service.py`) | Routes plain-language questions to tools over the signed artifacts. | Its pick is checked against a fixed tool list; answers are rendered from evidence. | Rule-based router |

**Measured with real models** (Ollama in GitHub Actions, `results/ai-results.json`): qwen2.5-coder 1.5B and 3B and llama3.2 3B all matched the same-run baseline's recall (+0) while the gate rejected 94 bad rules; 0 of 6 prompt injections changed a rule; the triage validator rejected 7 of 10 model verdicts and wrong closures went from 2 to 0. Small local models are safe here, not yet useful; the harness exists to measure a stronger one.

Run every agent with a real model: `./scripts/ai_eval.sh` (Ollama on a laptop, or any OpenAI-compatible endpoint via `VARIANTRY_LLM_URL`/`VARIANTRY_LLM_KEY`). It writes model and baseline results side by side and zips them. CI runs the same with Ollama (`eval`, `triage-agent`, `real-fixes` jobs).

**Why the mapper needs a model, from this fleet:** for GHSA-6757-jp84-gxfx (PyYAML FullLoader), lifting the fix commit's 14 changed functions through PyYAML's call graph yields `yaml.load`, `load_all`, `safe_load`, `safe_load_all`, and plugin-host reaches `yaml.safe_load`. But `safe_load` only shares helper code with the fix. The deterministic step therefore records a candidate path, never an exposure; deciding which entry points really expose the bug is the model's job, under the guardrail above.

Variantry covers Python, Go and Java. For each security fix it:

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
fix ─► baseline synth ─┐                   ┌─► CodeQL queries (diffed against Variantry in CI)
    └► LLM proposer ───┴─► validation gate ┴─► signed pack ─► scan ─► reachability ─► agent triage ─► in-toto attestation ─► admission
       untrusted, additive,  hits pre · misses post   sigstore             call graph    cited + checked     keyless, per artifact      Kyverno / Rego
       gate-feedback repair  quiet on real corpus
```

**Triage the scanners you already run.** Variantry ingests SARIF from CodeQL/GHAS, Semgrep and Grype and merges findings across tools. Each one gets evidence: a call path, tainted arguments, route types, whether the SBOM shows the dependency is imported. Each is routed to its CODEOWNER, and triaged results go back to GitHub code scanning with justified suppressions.

**Ask any service** (REST + gRPC): what went into it, where its dependencies came from, who owns the fix, and whether it can deploy.

Live results: `site/index.html`. Every number on it is built from `results/` by `tools/build_site.py`.

## What it does, mapped to the problem

| Need | Variantry |
|---|---|
| Know what went into a build | **Traced build provenance (SLSA v1).** Builds run hermetically and are traced: Python by an audit hook (every module and file loaded, checked against each package's RECORD hashes, plus startup hooks), Go from the binary's embedded build info, Java from `javac -verbose` mapped to Maven coordinates. The result is signed SLSA v1 provenance, verified against the SBOM and policy: version drift, packages nothing declared, tampered files, untrusted builders and undeclared startup hooks are denied; declared-but-never-used components become VEX `component_not_present` evidence. CI adds GitHub's keyless SLSA provenance for the same artifacts. |
| Where dependencies came from, across the fleet | **Fleet exposure.** One query ("which services ship pyyaml < 5.4?") or a sweep of every reviewed GitHub advisory, joined with build provenance, reachability, CODEOWNERS and the admission decision. CLI, REST (`/v1/exposure/<pkg>@<version>`), gRPC (`GetExposure`) and the Ask router. |
| Know what it declares | **SBOMs with usage evidence.** CycloneDX generated from `requirements.txt`, `go.mod` and `pom.xml`. Each component is marked *imported* or *declared but never imported* (a candidate to drop), and the SBOM digest is bound into the attestation. |
| Catch security problems before they ship | **Patch-to-detector.** Every fix becomes a rule that runs across all code, in **Python, Go and Java**. Each language uses its own parser (`ast`, `go/ast`, the JDK's javac tree API) and feeds one shared detector language, synthesizer, gate and eval harness. |
| Agentic and LLM-driven analysis | **LLM proposer.** It generalizes rules to API families, aliases and every unsafe value. If the gate rejects a proposal, the model gets one more round with the reasons. **Agentic triage** then investigates each finding with tools (entry points, callers, function source, argument flow). |
| Evaluation harnesses | **Every model vs. the baseline** on the same cases, gate and corpus, plus a prompt-injection suite, a triage benchmark, and a regression gate that blocks merges. |
| Guardrails that keep non-deterministic components reliable | **Detectors:** strict JSON in a small language that can't execute; model rules are additive only; budgets; an audit log. **Agent verdicts:** must cite tool results, agree with the call graph, and point to real sanitizing code (not comments) before calling anything safe. **VEX text:** must state the analysed status and cite only evidence. |
| …as inputs, targets and models change | **Inputs:** a metamorphic harness rewrites code without changing its meaning (renames, aliases, hoisted literals, helper functions, fully-qualified names, noise); rules must give the same answer. **Targets:** three languages through one IR. **Models:** each model's digest is recorded, every case runs k times to measure rule stability, and a model update has to re-pass the regression gate. |
| Custom CodeQL queries | **CodeQL compiler.** Every proven rule becomes a `.ql` query. CI runs CodeQL over the same benchmark files and reports every disagreement between the two engines. |
| Keep unsafe code out, and fix what's already in | **Fix-forward.** The edit from the original fix (the added keyword, the removed field, the changed constant, the added hardening call) is applied at every other finding. A patch is accepted only if the file still parses, the rule stops matching, and no rule matches more often than before. |
| Artifact signing and verification, attestation, policy-based admission | **Signing:** rule packs are signed keyless with Sigstore, and scanners pin the signer. **Attestation:** each service gets an in-toto assurance attestation (findings + reachability + triage), signed keyless in CI. **Admission:** Kyverno `verifyImages` and Rego admit only a fresh, verified, clean attestation, or one covered by an owned, expiring exception. |

## At scale

Measured on a 2-core machine over every real codebase on it: third-party Python packages, the Python standard library and the Go standard library, with each top-level package counted as one repository (`python -m variantry.scale`, `results/scale.json`):

| | |
|---|---|
| Repositories | **244** |
| Code | **4.96M lines**, 11,884 files (Python + Go) |
| Cold scan, all 62 rules | **81.2 s** (61,100 lines/s, 146.4 files/s) |
| Re-scan after 1% of files change | **1.5 s** (118 files) |
| Full re-scan, nothing changed | **0.9 s** (content-addressed cache) |
| Issues | 126 in 36 repos after merging 57 duplicate matches; 11 closed with evidence |
| Model calls on the scan path | **0** (models run once per fix, in the rule factory) |

**On large open-source repositories** (CI `scale-oss` job, 4 cores, `results/scale-oss.json`): Kubernetes, Django, Spring Framework, Elasticsearch, Moby, Airflow, Terraform and Home Assistant, **11.2M lines in 57,333 files, scanned cold in 372 s**; re-scan after 573 files change (1%): **12 s**; full re-scan from cache: **7.8 s**. Raw rule matches on these repos are not presented as vulnerabilities; the run measures throughput.

Results are keyed by `sha256(file) + pack digest`, so a push re-scans only what changed and a new pack only invalidates its own results. Workers are stateless and parallel per file. CI's `scale-oss` job runs the same benchmark on Kubernetes, Django, Spring Framework, Moby, Airflow, Terraform, Elasticsearch and Home Assistant. The org-scale deployment design is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## On real advisories

Curated cases show the mechanism works; this shows how far it goes on real code. `tools/mine_fixes_git.py` takes a seeded uniform sample of reviewed GitHub advisories that link a fix commit (Python, Go, Java), fetches each fix over git, and keeps every changed non-test source file before and after the fix. `python -m variantry.realbench` then reports (`results/realbench.json`):

| | Python | Go | Java | All |
|---|---|---|---|---|
| Advisories (file pairs) | 303 (507) | 326 (631) | 314 (575) | **943** (1713) |
| API-misuse fixes with a general rule | 26.7% of 45 | 14.3% of 35 | 30.4% of 69 | **25.5%** of 149 |
| Logic-bug fixes with a general rule | 8.5% of 258 | 11.7% of 291 | 8.6% of 245 | 9.7% of 794 |
| Deployed rules hitting other projects' fixed files (per 1k files, upper bound) | 58.8 | 85.4 | 44.2 | |

Sample: 1,200 advisories drawn uniformly (seed 7) from the 11,062 reviewed GitHub advisories that link a fix commit; 943 had a usable source change. 33 cases crashed or exceeded the 60 s per-case limit and count as failures. Python logic fixes also get deterministic **missing-guard rules** (the sink without the check the fix added): 19 → 22 Python logic advisories with a general rule; generalizing guards across projects is the model's job (`scripts/ai_eval.sh`).

**Temporal held-out** (70% of each language's advisories by publish date for training, the rest for testing, other projects only): 193 rules deployed after the learned noise filter dropped 18. They caught **2 of 40** later API-misuse advisories (5.0%), for example an XXE rule learned from one project catching GHSA-7g64-f2hm-vjxp in Apicurio Registry. In 24 later advisories a rule still fired on the fixed code. Rules from one project's fix rarely predict a different project's next bug; their value is variant analysis in the codebase that was fixed (72.5% held-out recall on curated variants) and regression guards. Cross-project recall with the model proposer is measured by `scripts/ai_eval.sh` and the `real-fixes` CI job.

Most real advisories are logic bugs (missing path checks, resource limits, authorization), which no call-level rule expresses; they are counted, not hidden. On real fixes the gate alone was too permissive: a refactor removes ordinary calls and a rule on them separates vulnerable from fixed. So every rule is tiered (`variantry/relevance.py`): a **general** rule must target a known sink or a security-relevant parameter and survive a noise filter learned on training-period fixed code; everything else is a **project-local** regression guard, never run fleet-wide.

## Fleet exposure

`python -m variantry.exposure sweep --adb advisory-database` checked all 8 services against all **38,877** reviewed GitHub advisories in about 2 s:

| | |
|---|---|
| Advisories touching a fleet package | 179 |
| Alerts an SBOM-only scanner would raise | 59 |
| ...of those, never in the build (dropped with evidence) | 26 |
| In transitive packages no SBOM lists (added) | 7 |
| Actionable, routed to an owner | **40**, across 7 teams; 11 on services currently allowed to deploy |

Real advisories rarely name vulnerable functions, so their reachability is reported as unproven rather than guessed.

## What it adds on top of a scanner

| Need from the team's listing | Variantry |
|---|---|
| Reduce manual triage of scanner and code-analysis findings | **Cross-scanner triage** (`variantry.ingest`). On the example fleet: 25 findings from 4 tools → 19 issues → 7 exploitable, 10 closed with evidence, 2 for a person. Against ground truth that's 18/19 correct, **0 real vulnerabilities closed**, and 92% of findings needed no human. |
| Common web and service vulnerabilities (IDOR, authn/authz) | **Route-aware access-control analysis** (`variantry.authz`) for Flask, FastAPI and Spring. On 14 labelled cases: 6/6 caught, 0 false positives. The cases were written alongside the detector, so real-world precision is unmeasured. |
| Where dependencies came from | **Origin checks** (`variantry.origin`): dependency confusion, typosquats, pins without hashes, a missing go.sum, http Maven repos. Online (in CI): PyPI PEP 740 provenance and very recent releases. A high origin risk blocks admission. |
| Who owns a fix | **CODEOWNERS routing** on every issue, plus a **remediation ledger**: time-to-fix, reopen rate, and fixes landed through fix-forward. |
| Answer questions about any running service | **Assurance API** (`variantry.service`, `proto/variantry.proto`). A model may route a question, but its pick is checked against a fixed tool list, and the answer is rendered from the evidence. |
| Integrations into developers' existing workflows | **GitHub** (`variantry.github`): PR reviews with ```suggestion``` blocks taken from verified fix-forward patches, check runs, and triaged SARIF uploaded to GHAS. |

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
- **CodeQL:** 62 rules compile to 21 Python, 26 Go and 15 Java queries. CI checks that each compiles and diffs CodeQL's results against Variantry.

**Gaps that are measured, not hidden**

- `pickle.loads` and `eval` are taint problems (libraries use them legitimately).
- The baseline catches `subprocess.run` but misses the wider `subprocess` family, and `exec.CommandContext`/`bash` in Go. The LLM has to earn these in CI.
- Java has no local noise corpus; CI adds JDK source and Maven source jars.

**About the data.** The scanner SARIF in `examples/scanner-output/` is sample input written in each tool's format. The CI job `ingest-real` runs the real CodeQL, Semgrep and Grype on the same fleet and triages their actual output. The curated cases (Python, Go, Java) and the triage cases were written for this benchmark. They are modelled on public vulnerability classes, and no code is copied from the affected projects. Separately, a CI job mines **real fix commits from the GitHub Advisory Database** and reports the gate pass rate and cross-project, same-CWE recall on them.

## Run it

```bash
pip install cryptography pytest          # Go 1.22+ and JDK 17+ for Go/Java
python -m pytest -q                      # 84 tests
tools/regenerate.sh dev.key dev.pub      # rebuild every result and the site

python -m variantry derive bench/cases/java-xxe.json            # fix → gated detectors
python -m variantry eval --out results/baseline.json            # benchmark + injection suite
./scripts/laptop_eval.sh                                    # same, with a local model (Ollama)
python -m variantry metamorphic results/baseline.json           # robustness under rewrites
python -m variantry triage [--model]                            # agentic triage benchmark
python -m variantry codeql results/pack.json --out codeql/      # compile rules to CodeQL

python -m variantry pack keygen --key dev.key --pub dev.pub
python -m variantry release --out pack.json && python -m variantry pack sign pack.json --key dev.key
python -m variantry scan examples/fleet --pack pack.json --pub dev.pub --sarif out.sarif
python -m variantry.sbom examples/fleet/checkout-api --out sbom.cdx.json
python -m variantry fleet examples/fleet examples/advisories/*.json --vex vex.json
python -m variantry.autofix examples/fleet --pack pack.json --sarif out.sarif     # verified fix-forward
python -m variantry attest create --service checkout-api --subject-dir examples/fleet/checkout-api \
    --pack pack.json --sarif out.sarif --fleet results/fleet.json --key dev.key --out att.json
python -m variantry admit att.json --pub dev.pub --subject-dir examples/fleet/checkout-api [--strict]
```

## Layout

| Path | What it is |
|---|---|
| `variantry/detector.py` | detector language; Python matcher (imports, typed receivers, taint, constant propagation) |
| `frontends/go`, `frontends/java` | call-fact front ends built on the languages' own parsers |
| `variantry/facts.py`, `variantry/match.py` | shared IR matcher and corpora for Go and Java |
| `variantry/synth.py`, `variantry/synth_facts.py` | deterministic patch-to-detector |
| `variantry/llm.py`, `variantry/pipeline.py` | quarantined proposer, gate-feedback repair, additive rules |
| `variantry/gate.py` | validation gate |
| `variantry/evalh.py` | eval harness, injection suite, stability, model digests, regression gate |
| `variantry/metamorphic.py` | meaning-preserving rewrites |
| `variantry/codeql.py`, `tools/codeql_*` | CodeQL compiler and differential check |
| `variantry/reach.py`, `variantry/vex.py`, `variantry/fleet.py` | call graph, OpenVEX, blast radius |
| `variantry/agent.py` | agentic triage and verdict validator |
| `variantry/reach_facts.py` | Go/Java call graphs and reachability |
| `variantry/autofix.py` | fix-forward with verification |
| `variantry/sbom.py` | CycloneDX generation with usage evidence |
| `site/lab.src.html`, `tools/build_lab.py` | in-browser lab (Pyodide) built from the same modules |
| `public/`, `tools/build_public.sh` | the deployed site (overview + lab), served by Cloudflare Pages |
| `variantry/provenance.py` | traced hermetic builds, SLSA v1 provenance, verification against SBOM and policy |
| `variantry/exposure.py` | fleet-wide exposure queries and advisory-database sweeps |
| `variantry/realbench.py`, `variantry/relevance.py`, `tools/mine_fixes_git.py` | real-advisory benchmark, rule tiers, git-based fix miner |
| `variantry/ingest.py` | cross-scanner triage (CodeQL, Semgrep, Grype SARIF) |
| `variantry/authz.py` | IDOR and missing-authentication detection |
| `variantry/origin.py` | dependency origin checks |
| `variantry/owners.py`, `variantry/ledger.py` | CODEOWNERS routing, remediation ledger |
| `variantry/service.py`, `variantry/grpc_server.py`, `proto/` | assurance API (REST + gRPC) |
| `variantry/github.py` | PR review, check run, GHAS SARIF |
| `variantry/pack.py`, `variantry/attest.py` | signed packs, in-toto attestations, admission |
| `policy/` | Rego (with `opa test` tests) and Kyverno policies |
| `bench/` | cases in 3 languages, injection suite, triage cases, corpus lists |

## Limits, stated plainly

- **Taint** is intra-procedural and flow-insensitive. **Reachability** is static in all three languages. Go and Java entry points come from `main`, router and handler registration, and framework annotations; libraries fall back to their public API. Reflection makes the answer "unknown", never "safe".
- **Fix-forward** only replays edits the original fix contains. Anything else is left to a model or a person, and must pass the same verification.
- **CodeQL mapping:** keyword conditions on Go calls have no CodeQL equivalent, and the generated query says so rather than approximating.
- **Noise budget:** a fixed number per rule, chosen once and reported. It was not tuned per case. On real data a second filter is learned from training-period fixed code only. Missing-guard rules need a full parse of every file that calls the sink, so they are checked on a fixed 1-in-20 corpus sample with the budget scaled to match.
- **Derived vulnerable symbols** come from function-level diffs, which over-claim when a fix touches shared helpers. They can only produce candidate paths; an exposure needs a model answer that passes the guardrail, and derived symbols never prove absence.
- **Python build tracing** sees what the build or smoke run loads. A package imported lazily inside a function is not loaded and is reported as "presence not ruled out", never as absent; only "never imported in the source and never loaded" counts as `component_not_present`.
- **Java builds here** can't reach Maven Central, so ledger-java's traced build only completes in CI (`build-provenance` job).
- **Real advisories** mostly lack vulnerable-symbol data, so their reachability is not proven either way.
