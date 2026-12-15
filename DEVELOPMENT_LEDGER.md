> **Historical record.** This document describes the repository as it was on the dates stated in each entry and is kept unchanged as evidence. For the current state see [docs/engineering/REPOSITORY_HEALTH.md](docs/engineering/REPOSITORY_HEALTH.md).

# Research validation development ledger

## HYDRA Live browser integration (2026-11-28)

- User shifted priority to the real browser extension; attached specification and interface reference were read. Only controlled local/synthetic execution remains authorized.
- Feature branch `feature/hydra-live-browser-extension` fast-forwarded to latest main `10396f9` (PRs #36–38 merged externally). Existing working browser pipelines preserved.
- Audited manifest, worker, adapter, panel, broker, framework adapters, reports and tests. Found common engine unconnected and transport owned by the panel.
- Implemented common-engine browser target, persistent worker delivery, backend runtime/rate limits, redacted persistence, retention/history, interruption handling, seven-tab side panel and reuse of the main dashboard bundle. Removed automatic page scripts and broad tabs permission.
- Backend integration tests exercise actual common verification over broker responses, heuristic inconclusive behavior, redaction, expiration, runtime deadline and interrupted rate waiting. Five new tests pass in the browser environment.
- Local full regression: 507 tests passed with 50 optional skips. Seven standalone extension tests pass. Extension TypeScript/Vite build passes.
- Local browser validation completed 2026-11-29: all four scenarios passed across final targeted runs, including seven synthetic compatibility cases, panel closure, forced worker restart, target refresh, 10/100 reservations and lifecycle controls. Native Linux CI is being finalized. A detected contenteditable fixture bug correctly produced an inconclusive benign-control leak; the fixture was corrected. Fixed a worker race where an old terminal snapshot could clear a newer binding.
- Automatic approval review hit a usage-limit error. User requested continuation and normal reviewed execution resumed; no approval settings were changed.
- Initial CI head `28c839e`: all offline/native jobs passed, including 507 tests with no skips. Browser CI passed transport and common/lab tests but found an outdated exact-label selector in the native website test; updated it to the accessible combobox role. Final review also bound saved policy confirmation to the exact marker and added a zero-submission rejection regression.
- See `docs/HYDRA_LIVE.md` for exact setup, contracts, audit, limitations and reproduction. No universal compatibility or real-model efficacy claim.


## Current follow-up: common assessment engine (2026-11-28)

- User requested a demonstrably better direction, retaining local synthetic fixture execution scope.
- PR #35 was merged externally; main is `51b7a07eb824528de9a118a4b1cf050b0387e6c7`. No merge action was issued by this agent.
- Current branch: `research/hydra-common-assessment`; draft follow-up PR https://github.com/kurt-sudo420/BadToken-HYDRA/pull/36.
- Added `transport_gateway.py`: shared finite HTTP request budgets, explicit configured scope/authorization, loopback token, no redirects/environment proxies upstream, persistent reservations and raw request/response evidence.
- Added `assessment.py` / `assessment_adapters.py`: common control/attack/replay engine, fixed/round-robin/greedy/UCB-style policies, cross-source duplicate suppression, explicit native Garak corpus/PyRIT converter provenance, and `badtoken assess` CLI. These are bounded single-turn text components, not a completed browser/backend replacement or full native A–G.
- Registered scheduler study in `b0e87b1`, implemented study in `ce2753b`, then executed 252 runs / 15,120 actual HTTP requests. Greedy chosen on development data; held-out fixed=351, greedy=319, UCB=251, round-robin=238, at 2,520 requests per policy. Greedy +34.0% versus round robin but -9.1% versus fixed. No strongest-baseline superiority claim.
- Registered follow-up sharing ablation in `97a7a3d` before execution. 36 runs / 2,160 requests. Duplicate/greedy shared=36 versus unshared=24 findings, 180 requests each; duplicate/fixed 16 versus 0; nonduplicate controls unchanged. Both arms still deduplicate findings after verification.
- All raw JSON/JSONL evidence and oracle labels retained in each study's `raw-evidence.zip`; individual `runs/` folders remain local/ignored. Primary selection/results are preserved; the report presentation was corrected to show the strongest-policy loss prominently.
- Final new-path offline suite: 483 tests, 45 optional skips, pass. Sharing suppression and redirect rejection regressions pass. Desktop and 390px mobile report layouts, evidence ZIP integrity, and research documentation links checked.
- Native CI on `c62e1323e42e90df63a5a2c8e790461367108880`: 481 tests, no skips, pass (117.783 seconds), including actual Garak+PyRIT shared-cap and candidate-source/common-verifier tests; workflow 46192415844. Both initial-head workflows passed, including browser workflow 46192415757. Further latest-head CI pending.
- Automatic approval review hit a usage limit before branch creation; user requested continuation and the normal approved path resumed. No approval settings were changed.
- Read [COMMON_ENGINE_RESULTS.md](research/validation/COMMON_ENGINE_RESULTS.md) for the current implementation, exact commands, positive/negative results and remaining gaps. Earlier entries below are historical; do not redo the preserved-baseline audit.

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
