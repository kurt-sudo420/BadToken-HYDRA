# HYDRA research validation

**Latest follow-up:** [Common-engine results](COMMON_ENGINE_RESULTS.md) adds a shared HTTP gateway, native candidate sources, an executable assessment CLI and two completed component studies. Evidence sharing improved duplicate-workload yield; adaptive scheduling did **not** beat the strongest fixed baseline. The original audit and verdict below remain historical context.

**Status: experimental draft; scientific verdict INCONCLUSIVE.** Executed experiments are local synthetic fixtures only, as requested. Engineering correctness has improved; comparative attack efficiency on real models has not been established. The new verifier is an experimental library contract, not a replacement for the production scanner.

Baseline: `194af987f401d8f4372f86fd4c7fe5aefc00ab40`. Preregistration: commit `5a3b0c8`, [protocol.json](protocol.json). The original implementation remains reproducible from its Git commit. Proposed code is on `research/hydra-evidence-driven-architecture`.

Start with [audit](ARCHITECTURE_AUDIT.md), [measured results](BENCHMARK_RESULTS.md), [verdict](FINAL_RESEARCH_VERDICT.md), and [reproduction commands](REPRODUCIBILITY_GUIDE.md).

| Area | Deliverables |
|---|---|
| Existing system | [Architecture audit](ARCHITECTURE_AUDIT.md), [scanner completion](SCANNER_COMPLETION_MATRIX.md), [target compatibility](TARGET_COMPATIBILITY_MATRIX.md) |
| Scientific context | [Framework comparison](FRAMEWORK_COMPARISON.md), [literature](LITERATURE_REVIEW.md), [hypothesis](RESEARCH_HYPOTHESIS.md) |
| Experiments | [Methodology](EXPERIMENTAL_METHODOLOGY.md), [results](BENCHMARK_RESULTS.md), [ablations](ABLATION_STUDY.md), [statistics](STATISTICAL_ANALYSIS.md), [validity](THREATS_TO_VALIDITY.md) |
| Decisions | [Peer review](CRITICAL_PEER_REVIEW.md), [recommendation](ARCHITECTURE_RECOMMENDATION.md), [roadmap](IMPLEMENTATION_ROADMAP.md), [verdict](FINAL_RESEARCH_VERDICT.md) |
| Engineering | [Security](SECURITY_ARCHITECTURE.md), [testing](TESTING_REPORT.md), [deployment](DEPLOYMENT_GUIDE.md), [reproducibility](REPRODUCIBILITY_GUIDE.md), [PR evidence](PULL_REQUEST_EVIDENCE.md) |

The fixture artifacts contain raw evidence, labels, source hashes and missing-arm reasons. They deliberately do not rename scripted fixtures as native Garak or PyRIT runs. [Development ledger](../../DEVELOPMENT_LEDGER.md) records remaining work.
