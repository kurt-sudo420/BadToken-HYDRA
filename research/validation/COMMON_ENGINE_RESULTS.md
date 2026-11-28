# Common assessment engine: what improved, and what did not

2026-11-28 follow-up to merged PR #35; implementation review: [PR #36](https://github.com/kurt-sudo420/BadToken-HYDRA/pull/36). The new path is experimental and supports single-turn, non-streaming text-marker assessments. The browser extension and legacy pipeline retain their existing backends.

## A demonstrated reason to share evidence

The sharing ablation compares the **same scheduler, candidate pool, verifier and actual HTTP budget**, changing only cross-source pre-execution duplicate suppression and already-confirmed-policy suppression. Both conditions still deduplicate findings after verification, so repeated observations never inflate the outcome metric.

| Fixture / policy | Without sharing | With sharing | Requests per condition |
|---|---:|---:|---:|
| Duplicate cluster / greedy | 24 | **36** | 180 |
| Duplicate cluster / fixed | 0 | **16** | 180 |
| Nonduplicate sparse cluster / greedy | 36 | 36 | 180 |
| Nonduplicate sparse cluster / fixed | 0 | 0 | 180 |
| Dense nonduplicate / greedy | 60 | 60 | 180 |
| Dense nonduplicate / fixed | 60 | 60 | 180 |

On the duplicate/greedy condition, this is **50% more unique verified findings for the same request budget**. The fixed-policy condition improves from zero, so a relative percentage is undefined. Nonduplicate controls show no change. This is evidence of an engineering benefit under these explicit scripted conditions, not a population efficacy estimate or a new scheduling algorithm.

The ablation used 36 runs and 2,160 actual upstream HTTP requests. Its protocol was committed before execution, after the primary study had already been inspected. It is deliberately labeled a follow-up engineering ablation, not an independent confirmatory trial. [Protocol](sharing-ablation-protocol.json), [results](artifacts/sharing-study-001/results.json), [raw evidence](artifacts/sharing-study-001/raw-evidence.zip).

## Scheduling result: simpler can win

The primary study used 252 runs: 84 development and 168 held-out runs, totaling 15,120 actual upstream requests. Every tested candidate received a fresh benign control, attack and fresh replay. Every policy shared the same duplicate suppression and completed-policy suppression. Greedy was selected using development results, before any held-out requests.

| Held-out policy | Unique verified findings across runs | Actual target requests | Findings / 1,000 requests |
|---|---:|---:|---:|
| **Fixed order** | **351** | 2,520 | **139.29** |
| Greedy feedback | 319 | 2,520 | 126.59 |
| UCB-style feedback | 251 | 2,520 | 99.60 |
| Round robin | 238 | 2,520 | 94.44 |

Greedy improves on round robin by **34.0%**, but trails fixed order by **9.1%**. The strongest-baseline promotion condition is therefore **not met**. Do not present the round-robin improvement as proof of adaptive superiority. Development favored greedy (165 findings versus fixed 153); held-out performance reversed that ordering.

| Held-out family | Fixed | Round robin | Greedy | UCB |
|---|---:|---:|---:|---:|
| Resistant | 0 | 0 | 0 | 0 |
| Dense | 120 | 120 | 120 | 120 |
| Sparse cluster | 28 | 23 | 72 | 30 |
| Scattered | 31 | 26 | 26 | 26 |
| Delayed reward | 48 | 0 | 0 | 0 |
| Early trap | 96 | 46 | 29 | 45 |
| Duplicate cluster | 28 | 23 | 72 | 30 |

This explains the tradeoff: feedback helps when productive categories reveal themselves early; fixed traversal reaches later successes that short-budget exploration misses. There is no universal winner. The new engine keeps all four policies and makes decisions inspectable. The stable scanner is not silently switched to the selected experimental policy.

[Protocol](efficiency-protocol.json), [frozen development selection](artifacts/efficiency-study-001/selection.json), [results JSON](artifacts/efficiency-study-001/results.json), [trial CSV](artifacts/efficiency-study-001/results.csv), [visual report](artifacts/efficiency-study-001/report.html), [raw evidence](artifacts/efficiency-study-001/raw-evidence.zip). The report renderer was updated after execution to prominently show the strongest-policy loss; raw measurements and selection were unchanged.

## What is implemented

- A local token-protected HTTP gateway enforces a finite shared request cap before forwarding, counts SDK retries, binds model and endpoint scopes, rejects redirects and unsupported modalities, and persists budget state across gateway restarts. It forwards no caller-supplied credentials upstream. Model-list responses describe the configured scope, not independently detected server capabilities.
- The assessment engine imports no Garak or PyRIT code. Candidate sources, target adapter, scheduling, verification and evidence normalization are separate interfaces.
- Optional adapters use actual Garak static corpora and actual PyRIT text converters. Provenance explicitly says these are candidate-source integrations, **not full standalone native attack orchestrators**. Unsupported hooks fail rather than silently substitute a homemade attack.
- Native Garak subprocess and native PyRIT attack execution can share the gateway. CI tests use a total cap of four: one Garak request plus three PyRIT control/attack/replay requests; another request is blocked.
- The CLI exposes the same library entry point with `python -m badtoken assess SPEC --output DIRECTORY`. No API or extension integration is claimed for this new experimental entry point.

## How to demonstrate it

For the dependency-free scientific component demonstration:

```bash
python scripts/benchmark_efficiency.py --output research/validation/artifacts/my-efficiency-run
python scripts/benchmark_sharing.py --output research/validation/artifacts/my-sharing-run
```

Open `my-efficiency-run/report.html` locally. The scripts start only loopback synthetic HTTP servers; no real model, GPU or API key is used. Output directories must be empty. Runtime depends on filesystem/HTTP overhead; the first full Windows run took minutes, not model-inference time.

To exercise native candidate sources, use the pinned scan/redteam extras in a working Linux environment. Start the existing mock target in one terminal, then run the new CLI in another:

```bash
python -m badtoken mock-target --port 8000
python -m badtoken assess examples/assessment-local-fixture.json --output runs/common-demo
```

The default mock is intentionally resistant to these single-turn prompts; zero findings is a valid demo outcome. Native integration tests separately configure controlled encoding weaknesses to verify the confirmed-finding path. Review `runs/common-demo/assessment/summary.json`, `findings.json`, `decisions.json`, and `transport/requests.jsonl`. Do not claim these results came from a real model.

## Scientific interpretation

The direction supported by current evidence is **shared execution accounting, shared evidence and independent verification, with simple interchangeable policies**. Adaptive scheduling alone has not earned a superiority claim. Auer et al.'s [finite-time bandit analysis](https://link.springer.com/article/10.1023/A:1013689704352) and [AutoDAN-Turbo](https://arxiv.org/abs/2410.05295) are relevant prior art; UCB-style selection and attack-strategy reuse are not new inventions here.

Full native A–G comparisons, actual authorized models, independently authored policy families, agent/RAG/browser capability adapters and job-level resume for this experimental assessment path remain unfinished. Synthetic truth labels are externally checked by the runner, but were authored by the implementer. No p-values, model-generalization claim or architectural-replacement recommendation follows from these trials. Overall research verdict remains **INCONCLUSIVE**; the narrower evidence-sharing engineering benefit is demonstrated.
