# Variantry at organisation scale

What runs where when the fleet is thousands of repositories and the CI system sees tens of thousands of pushes a day.

## Shape

```
push / PR webhook ──► change planner ──► scan queue (sharded by repo) ──► stateless workers (k8s, autoscaled)
                         │                                   │               │  content-addressed result cache
                         │ only changed files + files whose  │               │  key = sha256(file) + pack digest
                         │ rules changed (new pack digest)   │               ▼
                         ▼                                   │        findings + evidence store
                 fix feed (GHSA, internal fixes) ──► rule factory (synth + LLM proposer + gate + eval) ──► signed packs (OCI)
                                                                             │
                                  triage service (cross-tool SARIF, reachability, agent) ◄──┘
                                             │
           ┌─────────────────────────────────┼──────────────────────────────┐
           ▼                                 ▼                              ▼
  PR reviews / check runs / GHAS     in-toto attestation per artifact   Ask API (REST/gRPC)
  (fix-forward suggestions)          attached as an OCI referrer         owners, builds, deps, admission
                                             ▼
                                  Kyverno / Rego admission at deploy
```

## Why it scales

| Concern | Design | Measured here (2 cores) |
|---|---|---|
| Re-scanning unchanged code | Results keyed by `sha256(file) + pack digest`; vendored copies and branches share entries | full re-scan of 11,884 files from cache: **0.9 s** |
| Every push | Change planner sends only changed files; a new pack invalidates only results for that pack | 1% of files changed: **1.5 s** |
| Cold start / new pack | Embarrassingly parallel per file; Python over a process pool, Go/Java front ends in batches | **146 files/s, 61k lines/s** on 2 cores; linear in workers |
| Model cost | Models run once per *fix* in the rule factory, not per file or per scan; scans are deterministic | 0 model calls on the scan path |
| Model change | Rule factory re-runs the eval harness; a model that regresses or lets injection change a rule can't publish packs | regression gate in CI |
| Trust in rules | Packs are signed keyless; workers verify the signer before loading | unsigned / tampered packs refused |
| Trust in results | Attestations bind subject digest, SBOM digest, pack digest and findings, signed by the CI identity | admission verifies all four |
| Noise for people | Cross-tool dedupe, evidence-backed closure, CODEOWNERS routing; only `needs_review` reaches a human | 92% of findings need no human (example fleet) |
| What went into a build | Hermetic, traced builds emit signed SLSA v1 provenance; admission checks it against the SBOM | drift, injected packages, tampered files, startup hooks denied |
| "Who ships X?" | Exposure index joins provenance, reachability, CODEOWNERS and admission; advisory database swept on every update | 38,877 advisories × 8 services: ~2 s |
| Multi-language | One rule language and gate over call facts from each language's own parser | Python, Go, Java |

## Run the scale benchmark

```bash
python -m variantry.scale --pack results/pack.json --roots /path/to/checkouts ... --out results/scale.json
```

CI's `scale-oss` job runs the same benchmark on large open-source repositories (Kubernetes, Django, Spring Framework and others; see `bench/scale-repos.txt`) on a 4-core runner.
