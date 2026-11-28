# Pull request evidence

This change is **experimental/draft**, with no automatic merge. It contains engineering corrections and an experimental evidence contract, not an architectural superiority claim or completed universal-scanner release.

Reviewable improvements:

- Per-role PyRIT transport caps with durable atomic request reservations.
- Resume floors retain requests from actions killed before checkpointing.
- Changed benchmark configuration cannot silently reuse results; partial runs are resumed, trial indices preserved, incomplete runs excluded.
- Legacy FDR is correctly named and confirmatory eligibility is disabled.
- Framework-neutral marker evidence contract with complete control/replay checks and conflict-preserving deduplication.
- Reproducible baseline/proposed fixture study, protocol, research review and declared compatibility/remaining work.

Evidence: [results](BENCHMARK_RESULTS.md), [tests](TESTING_REPORT.md), [protocol](protocol.json), [raw artifacts](artifacts/fixture-study-001/results.json). The actual baseline admitted five attacker attempts under a limit of two; the proposed hook admitted two. No model attack efficiency comparison was executed.

Review risks: SQLite adds synchronous I/O before PyRIT requests; uncertain-delivery reservations deliberately overcount; old unbound benchmark indices now require a new directory; role caps may stop an attack earlier; the experimental verifier is not yet the native report path. Garak hard accounting and unjournaled helper calls remain unresolved.

Merge gates: relevant offline/native integration tests pass, reviewer accepts conservative accounting semantics and migration behavior, and documentation matches supported scope. Architectural replacement gates remain unmet. PR URL and exact CI evidence are recorded in the ledger when available.

Published as [draft PR #35](https://github.com/kurt-sudo420/BadToken-HYDRA/pull/35). Code commit `d8a2baa83e6989c487d0b16b0e808412dbed0942` passed all [offline/native CI jobs](https://github.com/kurt-sudo420/BadToken-HYDRA/actions/runs/46110470245) and [browser-extension CI](https://github.com/kurt-sudo420/BadToken-HYDRA/actions/runs/46110470205). Native Linux integration ran 472 tests with no skips and generated a completed smoke report. The following documentation commit records these results without changing executable code.
