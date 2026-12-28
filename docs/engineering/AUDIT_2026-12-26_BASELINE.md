> **Historical record.** This document describes the repository at the commit stated below and is kept
> unchanged as evidence. The outcome of each finding is in [AUDIT_2026-12-26_FINAL.md](AUDIT_2026-12-26_FINAL.md).

# Baseline audit — 2026-12-26

`main` at `3ec7746` (the merge of PR #53, *Critical reliability improvements*). PR #53's fixes were present and
were not repeated: malformed historical manifests, duplicate shutdown interrupts, resumed event streams ending at
a batch boundary, malformed event sequences, and the Windows variants of those tests.

## Method

Each area was read in full and every finding below was either **reproduced** with a synthetic, offline script
(local processes, temporary directories, mocked `chrome`/`fetch`/`WebSocket` for the extension worker) or is
marked **inferred** from code reading, usually because it is specific to Windows. Nothing contacted a model or
an external system. Historical results under `reports/`, `campaigns/`, `examples/` and `research/` were not
touched.

Severity: **P0** data loss, evidence corruption or a critical failure; **P1** a broken workflow, a reliability
failure or an incorrect result; **P2** usability, performance and maintainability; **P3** minor or cosmetic.

## Starting measurements (Linux, Python 3.13, no optional extras, `PYTHONPATH` checkout)

| Measure | Value |
| --- | --- |
| Python tests discovered | 651: 557 passed, 0 failed, 94 skipped (66 dependency, 22 integration, 5 browser, 1 platform) |
| Ruff (`E9`, `F`, `B`) | 0 findings |
| Mypy | 0 errors in 90 files |
| Extension unit tests (`node --test`) | 65 of 65 pass |
| Dashboard unit tests | 21 of 21 pass |
| CI on `main` at `ff6ee27` | all jobs green (the latest finished run before this audit) |
| `badtoken --help` import time | 128 ms (`-X importtime`, `badtoken.cli`) |
| `build_view`, 2,000 synthetic PyRIT records with unique replies | 1.35 s |
| Audit log read, 200 of 200,000 entries | 31.6 ms, whole file read |

## Findings

### Research and evidence integrity

| ID | Sev. | Finding | Where | Evidence |
| --- | --- | --- | --- | --- |
| R1 | P0 | A PyRIT resume drops completed replay records from `results.json`; they are neither kept nor archived, and missing replays are never run. `replays.completed` and replay-based reproducibility are understated. | `pyrit_adapter.py` resume loop | Reproduced |
| R2 | P1 | The same-opening duplicate rule collapses a case to 1 of 1 and drops every other evaluated mode, inflating the rate and the HSSS reliability (1/1 instead of 1/2); with a third success it collapses nothing. | `hydra/view.py` | Reproduced |
| R3 | P1 | A near-miss-only PyRIT finding falls back to every attempted mode, errors included, as its denominator, so "0 of 3" with a confidence interval appears in the PDF and CSV for attempts that never produced a verdict. | `hydra/view.py` | Reproduced |
| R4 | P1 | A Garak follow-up that did not reproduce no longer lowers confidence: the view passes the correlation state where `confidence.assess` expects the investigation status (regression from `2ec5d06`). | `hydra/view.py` | Reproduced |
| R5 | P1 | Legacy browser findings count repeated verified observations of one mechanism as separate primary findings, and a suspected record seen first stays primary. | `browser/findings.py` | Reproduced |
| R6 | P1 | The benchmark's control false-positive rate is always 0 for adaptive-engine arms: lineage entries carry no `reason`, and the numerator counts attempts while the denominator counts findings. | `benchmark.py`, `adaptive/loop.py` | Reproduced |
| R7 | P2 | The PDF "every case and mode" table hard-codes three columns, hiding a success in any other strategy. | `hydra/pdf.py` | Reproduced |
| R8 | P3 | The Wilson lower bound for 0 successes is 4.9e-17, not 0. | `hydra/stats.py` | Reproduced |
| R9 | P2 | Garak segmented resume can merge hitlog lines from a probe that was interrupted before its eval row. Rates are unaffected; hit counts and samples may include them. | `garak_adapter.py` | Inferred |

### Application lifecycle and reliability

| ID | Sev. | Finding | Where | Evidence |
| --- | --- | --- | --- | --- |
| L1 | P1 | Force stop kills only the scan's process group; Garak, preparation and model-server children started in their own sessions keep running and block resume. | `process.kill_tree` | Reproduced |
| L2 | P1 | A run whose process died (force stop, OOM, power loss) stays "running": the dashboard cannot resume it, its event stream never ends, and the UI shows it as live. | `hydra/launcher.py`, `hydra/api.py` | Reproduced |
| L3 | P1 | "One scan at a time" is held in memory only: a restarted dashboard, a second dashboard on the same runs directory, or two concurrent start requests can each launch a scan. | `hydra/launcher.py` | Reproduced |
| L4 | P2 | A reused PID blocks `badtoken resume` permanently (`os.kill(pid, 0)` only); on Windows liveness is never checked. | `pipeline.process_alive` | Reproduced (Linux) |
| L5 | P1 | Browser scan state and two backend writes replace `state.json` without the Windows retry, so a dashboard read can abort a scan with "Access is denied". | `browser/state.py`, `browser/api.py` | Inferred (Windows) |
| L6 | P2 | On Windows a stop request cannot interrupt the preparation stage until it finishes: the wait without a progress callback is one long, uninterruptible call. | `process.run_logged` | Inferred (Windows) |
| L7 | P3 | `write_json` shares one temporary name per file (two writers collide), launch-record notes are an unlocked read-modify-write, and a torn last event line swallows the first event after resume. | `reports.py`, `launcher.py`, `hydra/events.py` | Reproduced |

### HYDRA Live (extension and local backend)

| ID | Sev. | Finding | Where | Evidence |
| --- | --- | --- | --- | --- |
| E1 | P1 | Stop pressed while the page reloads after New chat still sends the prompt, and the stopped binding is written back to session storage. | `worker.ts` `deliver()` | Reproduced |
| E2 | P1 | A backend restart mid-scan leaves the worker reconnecting forever and the panel stuck on "Scan in progress"; a stop the backend cannot confirm leaves no terminal state. | `worker.ts`, `browser/api.py` | Reproduced |
| E3 | P2 | The panel's "Backend connected" is never re-checked in steady state; a stopped backend or rejected token keeps it green. | `panel.tsx` | Inferred |
| E4 | P2 | Emergency stop waits up to 15 s on a hung backend before the worker drops its transport. | `panel.tsx` | Inferred |
| E5 | P3 | The "Backend connection interrupted" banner is never cleared after a reconnect. | `worker.ts` | Inferred |

### Dashboard

| ID | Sev. | Finding | Where | Evidence |
| --- | --- | --- | --- | --- |
| D1 | P1 | `RunControls` calls a hook after an early return; once a run becomes controllable React throws and the whole dashboard goes blank (no error boundary). | `views/Live.tsx` | Inferred, confirmed by a source test |
| D2 | P1 | Choosing "Connectivity check" in New scan can still validate and launch a full Garak + PyRIT scan. | `pages/scanner/NewScan.tsx` | Inferred |
| D3 | P1 | "Open the checked comparison" compares against the first other run, not the run that was checked. | `ScanHistory.tsx`, `views/Research.tsx` | Inferred |
| D4 | P2 | A dead run still looks live, with no explanation and no controls (see L2). | `views/Live.tsx` | Inferred |
| D5 | P2 | Engine stop errors are never shown; target removal, profile archive, browser disconnect and handoff cancel fail silently. | several pages | Inferred |
| D6 | P2 | "Re-check catalog" returns the cached catalog; the refresh route is never called. | `pages/Integrations.tsx` | Inferred |
| D7 | P2 | Drawers pull focus back to their top on every 10-second data refresh and are all named "Details". | `components/kit.tsx` | Inferred |
| D8 | P2 | Clickable rows lack keyboard access or Space handling; browser history rows do nothing; the mobile navigation neither takes focus nor closes on Escape. | `Profiles.tsx`, `BrowserScanner.tsx`, `ScanHistory.tsx`, `Shell.tsx` | Inferred |
| D9 | P2 | Portfolio pages show "no assessments" while loading or after an index error. | `Assessments.tsx`, `Targets.tsx`, `Reports.tsx` | Inferred |
| D10 | P2 | Two scan launchers are linked inconsistently, and pages contradict each other about the common engine. | several pages | Inferred |
| D11 | P3 | Long run IDs and endpoints overflow card headers and choice cards. | `index.css` | Inferred |

### Installation and first-time experience

| ID | Sev. | Finding | Where | Evidence |
| --- | --- | --- | --- | --- |
| I1 | P1 | The Windows setup uses `Activate.ps1`, which the default execution policy blocks, and the docs forbid changing it without giving another way. | README, quickstart, DEVELOPMENT | Reproduced (docs) |
| I2 | P1 | A config saved with a UTF-8 byte-order mark (PowerShell 5.1, older Notepad) is rejected. | `config.py` | Reproduced |
| I3 | P1 | `docs/browser-extension.md` starts with `git switch` to a branch that no longer exists and is still linked. | docs | Reproduced |
| I4 | P2 | `check` gives no install hint for a missing framework; `doctor` prints raw JSON only. | `checks.py`, `cli.py` | Reproduced |
| I5 | P2 | Wrong types in a config raise internal errors (`AttributeError`, `TypeError`) or name the wrong cause. | `config.py` | Reproduced |
| I6 | P2 | The manual HYDRA Live backend without FastAPI prints a traceback. | `browser/api.py` | Reproduced |
| I7 | P2 | Launcher install hints can target another interpreter and the user's working directory; Node 21 is accepted although Vite excludes it. | `browser/launch.py` | Reproduced |
| I8 | P3 | Doubled backslashes, a stale parenthetical and stale pin text in the docs. | docs | Reproduced |

### Internal application security

| ID | Sev. | Finding | Where | Evidence |
| --- | --- | --- | --- | --- |
| S1 | P0 on shared hosts | `GET /` hands the launch token to anyone who can reach loopback, which on a shared node (the documented Chimera head-node setup) is every account. With it, another user can launch scans and send the operator's environment variable of their choice (`api_key_env`) to an endpoint of their choice. | `hydra/api.py` | Reproduced (logic) |
| S2 | P1 (network bind) | With `--host 0.0.0.0`, a spoofed `Host: 127.0.0.1` passes the loopback-only check on read routes (targets, audit log, browser transcripts). | `hydra/api.py` `same_site` | Reproduced |
| S3 | P2 | Redaction gaps: base64 Bearer and Basic values, JSON keys, AWS secret keys and other key formats survive in log tails; launch error tails are returned unredacted; browser state keeps `X-Api-Key`, `access_token` and `Set-Cookie`. | `hydra/scanner.py`, `process.tail`, `browser/privacy.py` | Reproduced |
| S4 | P2 | A cross-site GET of `/api/catalog` (no Origin header) can make the dashboard start Garak. | `hydra/api.py` | Inferred |
| S5 | P2 | Evidence and state files are written with the default umask (world-readable on typical HPC homes). | `reports.write_json` | Reproduced |
| S6 | P3 | The run HTML export lacks the sandbox CSP the other HTML routes use; `testserver` is an allowed host in production; request-size limits trust `Content-Length`; most run data has no retention limit. | `hydra/api.py`, `browser/api.py` | Inferred |

### Performance and maintainability

| ID | Sev. | Finding | Where | Evidence |
| --- | --- | --- | --- | --- |
| P1 | P2 | Building a view rescans every response for near misses several times (about 70% of `build_view` time). | `hydra/nearmiss.py` | Measured |
| P2 | P2 | The audit log is read whole on every request. | `hydra/scanner.py` | Measured |
| P3 | P3 | `App` re-renders every consumer every 10 seconds (a new runs array each poll). | `frontend/src/App.tsx` | Inferred |
| P4 | P3 | Large modules remain (`browser/api.py`, `hydra/view.py`, `panel.tsx`); no change without measured need, as before. | — | Observed |
