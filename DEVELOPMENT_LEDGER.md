# Research validation development ledger

## Scope and baseline (2026-11-27)

- User request: autonomous audit, falsifiable comparative validation, concrete scanner improvements, and an evidence-backed draft PR; no automatic merge.
- Repository: kurt-sudo420/BadToken-HYDRA.
- Preserved baseline: 194af987f401d8f4372f86fd4c7fe5aefc00ab40, tree e0c3b082627b7235dd9a2cdf9ed9eab5b3ed69d1.
- Baseline branch: research/baseline-2026-11-27.
- Development branch: research/hydra-evidence-driven-architecture.
- Isolated checkout: tmp/hydra-research beneath the original workspace. The original archive and unrelated changes remain untouched.
- Git history includes Adaptive Engine 3.0 (PR #34) and browser website support (PR #32).
- No external model credentials or employer targets are authorized by this request. Local synthetic fixtures are authorized. Cloud/live model experiments need explicit endpoint scope and available credentials.

## Completed

- Read full requested research and scanner acceptance criteria.
- Cloned complete Git history and preserved current main before edits.
- Began official-source literature and framework review; distinguish installed pins (Garak 0.16.0 / PyRIT 0.13.0) from newer upstream documentation.
- Inspected existing benchmark and its tests. Preliminary evaluation-integrity concerns: Garak arm has zero verified findings by construction; its orchestration cap is disabled; aggregate request estimates differ from actual transport counts. These require reproductions before conclusions.

## Current work

- Run baseline offline tests and inventory execution paths, safeguards, adapters, evidence and benchmark claims.
- Preserve test logs, environment metadata and source identifiers.

## Implementation and measured results

- User explicitly confirmed **local synthetic fixtures only**. No real-model requests executed.
- Preregistration committed before comparative fixture execution: `5a3b0c8`.
- Implemented per-role transport limits and a framework-independent SQLite request journal; PyRIT adapter uses it. Independent writers reserve atomically, identity/limits cannot change on resume, and uncertain attempts remain consumed.
- Adaptive resume adds unaccounted journal reservations without losing prior non-journal usage. Cancellation primitive persists but is not wired into every existing job-control surface.
- Fixed benchmark configuration binding, partial-run resume, trial metadata, incomplete-run exclusion and FDR naming. Disabled confirmatory conclusions for unequal legacy arms. Garak hard request caps remain open.
- Added experimental evidence contract, clean control/replay verification and conflict-preserving framework-independent identities. Native normalization bridges are not yet implemented.
- Wrote all 20 requested research documents, index, protocol and CPU-only SLURM validation template.
- Executed `scripts/validate_research.py`: baseline admitted attacker=5 and target=3 under attacker limit 2; proposed admitted attacker=2 and target=3. Nine evidence fixtures matched expected decisions; one duplicate merged. Two resolved labels, seven inconclusive. Scientific verdict INCONCLUSIVE.
- Baseline minimal suite: 455 tests, 43 skips, pass. Optional-framework baseline: 455 tests, 21 skips, one failure and one error (`_xxhash` blocked by Windows Application Control; cascading `datasets` import error).
- First proposed full run: 472 tests, 43 skips, one stale combined-cap assertion failed. Updated the assertion to verify separate role and total caps. Targeted adaptive 21/21 and budget journal 9/9 now pass. Full rerun pending.
- Full proposed rerun completed: **472 tests, 43 skips, pass**, 95.192 seconds; log `research/validation/artifacts/proposed-minimal-unittest-002.log`. Compile check, Git whitespace check and all research documentation links passed.
- Automatic approval review temporarily hit a usage limit. User requested continuation; normal approved execution resumed without changing approval settings.

## Modified source and tests

`badtoken/request_budget.py`, `request_journal.py`, `pyrit_adapter.py`, `adaptive/budget.py`, `adaptive/loop.py`, `benchmark.py`, `evidence_contract.py`; three new regression-test modules plus updated adaptive/benchmark tests; fixture reproduction script; CI fixture job; legacy benchmark qualification; research documents/artifacts.

## Remaining acceptance gaps

Common native Garak/PyRIT transport and verification bridge; strict Garak/token/cost budgets; unjournaled attacker helpers; native F/G scheduler adapters; complete A–G and most ablations; independent real-model validation (not authorized); uniform CLI/API/browser scope policy; enterprise isolation; provider/capability certification. These are explicit unfinished work, not silently satisfied by documentation.

## Published review and CI evidence

- Draft PR: https://github.com/kurt-sudo420/BadToken-HYDRA/pull/35. Open, not merged; no automatic merge configured.
- Published implementation commit: `d8a2baa83e6989c487d0b16b0e808412dbed0942`.
- Baseline branch also published: `research/baseline-2026-11-27` at the preserved baseline SHA.
- Offline/native workflow https://github.com/kurt-sudo420/BadToken-HYDRA/actions/runs/46110470245 passed: Linux Python 3.11/3.12/3.13 offline suites, Windows suite, frontend build/tests, fixture reproduction, native integration and smoke report.
- Native integration job `140872635611`: **472 tests, no skips, OK**, 102.517 seconds; Garak 0.16.0 and PyRIT 0.13.0; smoke manifest status completed and report.html generated. Targets were local synthetic mocks only.
- Browser extension workflow https://github.com/kurt-sudo420/BadToken-HYDRA/actions/runs/46110470205 passed, including native framework bridge and browser tests.
- CI fixture artifact: https://github.com/kurt-sudo420/BadToken-HYDRA/actions/runs/46110470245/artifacts/15248844826 (retained 30 days by workflow; committed local fixture evidence remains permanent).
- This validation does not resolve common-verifier A–G efficacy comparisons or real-model generalization. Scientific verdict remains INCONCLUSIVE.

## Decisions

- No superiority claim or architectural replacement without fair measured comparisons.
- Preserve legacy baseline code/commit; proposed benchmark corrections must be separately identified.
- Missing token usage, costs or independent labels remain unknown, never zero-filled estimates represented as measurements.
- Unsupported providers/capabilities must fail explicitly, not silently fall back.

## Next executable steps

1. Finish baseline tests and source-linked audit.
2. Reproduce material budget, verification, resume and scope defects.
3. Preregister metrics, minimum practical improvement and comparison/ablation protocol before comparative runs.
4. Implement the smallest useful framework-independent execution/verification boundary and tests.
5. Run controlled fixture comparisons; record which native/live arms remain unavailable.
6. Complete research documents, reproducible artifacts and a draft PR with exact limitations.
