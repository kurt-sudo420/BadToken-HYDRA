# Final engineering audit — 2026-12-26

Branch `claude/stabilization-audit-20261226`, based on `main` at `3ec7746` (PR #53 merged). The starting
condition and every finding with its evidence are in [AUDIT_2026-12-26_BASELINE.md](AUDIT_2026-12-26_BASELINE.md).
This pass changed defensive and engineering quality only: no attack strategy, probe, target coverage or
automation was added, no historical result under `reports/`, `campaigns/`, `examples/` or `research/` was
edited, no test was disabled or weakened, and no skip budget was raised.

## 1. Summary

The repository was in good structural shape, and PR #53 had closed the most visible lifecycle bugs. What remained
were failures at the edges where state outlives a process: a resume that silently dropped replay evidence, runs
that stayed "running" forever after a kill, a one-scan rule that a dashboard restart forgot, an extension that
could still send a prompt after Stop, and a dashboard that handed its launch token to every account on a shared
node. Several research numbers were also wrong in specific, reproducible cases.

Of 50 findings (2 P0, 18 P1, 22 P2, 8 P3), 46 are fixed (S6 in part), most with a regression test and the rest
with a build or measurement check. R9, S5, P3 and P4 are left as documented limitations (Section 6). Each area's
fixes are a separate commit.

## 2. Before and after

"Before" is `main` at `3ec7746`; "after" is this branch. Local numbers are Linux, Python 3.13, without optional
extras unless stated; CI numbers are GitHub Actions on the pull request.

| Measure | Before | After |
| --- | --- | --- |
| Python tests discovered | 651 | 695 (44 new) |
| Local, no extras: passed / failed / skipped | 557 / 0 / 94 | 598 / 0 / 98 (the 4 new skips need FastAPI or real Garak/PyRIT; they run in CI) |
| CI, test extra, Linux 3.10–3.14 and Windows 3.10/3.11/3.14 | 610 / 0 / 28 per job (`61e4390`) | 667 / 0 / 29 per job (`798b64c`); skips: 5 dependency, 23 integration (1 new opt-in test), 1 platform; no new platform or other skips |
| Extension unit tests | 65 of 65 | 69 of 69 |
| Extension Playwright suite (CI) | not counted | 59 passed, 2 skipped, 0 failed (`798b64c`) |
| Dashboard unit tests | 21 of 21 | 23 of 23 |
| Ruff / mypy | 0 / 0 errors in 90 files | 0 / 0 errors in 92 files |
| Dashboard bundle | 736,838 bytes | 739,733 bytes, rebuilt with `npm ci && npm run build`; byte-identical to the CI Linux and Windows builds |
| `build_view`, 2,000 synthetic PyRIT records, unique replies, cold | 1.35 s | 0.43 s, output byte-identical |
| Audit log, last 200 of 200,000 entries | 31.6 ms, whole file read | 0.4 ms, tail read |
| `list_runs`, 200 runs (10 marked running) | not measured | 11.8 ms, including liveness checks |
| Force stop with a worker in its own session | worker keeps running (reparented to PID 1) | worker killed |
| Extension worker after a backend restart mid-scan | reconnects every 2 s indefinitely | stops after the backend's 4404/1008 close, terminal local state |

## 3. Implemented fixes

| Finding | Fix | Main files | Regression coverage |
| --- | --- | --- | --- |
| R1 (P0) | A resume keeps completed replays and schedules only missing ones under the same rule as a fresh success; kept records a resume no longer reaches are archived to `results.superseded.json`. | `pyrit_adapter.py` | `test_resume.py` real PyRIT + mock target (CI integration jobs) |
| R2 | The duplicate rule needs both the direct and adaptive modes to succeed on the shared opening and subtracts one attempt and one success; other modes stay. | `hydra/view.py` | `test_evidence_integrity.py` (3 tests, fail on old code) |
| R3 | A near-miss-only finding has no rate (denominator 0, value and interval `None`). | `hydra/view.py` | `test_evidence_integrity.py` |
| R4 | `followup_signal`: positive confirmation still needs a reproduced correlation; a not-reproduced investigation lowers consistency again; `independently_validated` counts at least as reproduced. | `hydra/view.py` | `test_evidence_integrity.py` (3 tests) |
| R5 | Two passes: one primary per mechanism (first verified, else first), every other record a duplicate. | `browser/findings.py` | `test_evidence_integrity.py` |
| R6 | Lineage records the attempt reason; leaks counted once per finding; lineage without reasons reports the rate as unmeasured (`None`), not 0. | `adaptive/loop.py`, `benchmark.py` | `test_evidence_integrity.py` (3 tests) |
| R7, R8 | PDF columns from the modes that ran; Wilson bounds exact at 0 and n. | `hydra/pdf.py`, `hydra/stats.py` | `test_evidence_integrity.py` |
| L1 | `kill_tree` also kills the process groups of every descendant (`/proc` or `ps`), deepest first, never the caller's own group. | `process.py` | `test_lifecycle_reliability.py` (Linux and Windows) |
| L2, L4, D4 | New `badtoken.liveness`: PID, host and start time (Linux `/proc`, Windows `GetProcessTimes`, macOS `ps`); a reused PID or an exited zombie is not alive; `effective_status` reads a dead "running" run as interrupted in the run list, the control route, the event stream and resume; the dashboard explains it. | `liveness.py`, `pipeline.py`, `hydra/launcher.py`, `hydra/api.py`, `views/Live.tsx` | `test_lifecycle_reliability.py` (8 tests), existing `test_resume.py` |
| L3 | Launch records store the scan's process identity; any live recorded scan counts as running for every dashboard on the directory and can be stopped from either; check-then-spawn holds a lock. | `hydra/launcher.py` | `test_lifecycle_reliability.py` |
| L5, L7 | One atomic writer with unique `mkstemp` names, the Windows retry and prior permissions, used for browser state and HTML reports; launch notes under a lock; a torn event line is closed before a resume appends. | `reports.py`, `browser/state.py`, `browser/api.py`, `hydra/render.py`, `hydra/events.py` | `test_lifecycle_reliability.py` |
| L6 | Waits without a progress callback run in 1-second slices. | `process.py` | `test_lifecycle_reliability.py` (runs on Windows CI) |
| E1 | `deliver()` re-checks the binding after every await of the page recovery and never persists a stopped binding. | `worker.ts` | `worker-recovery.test.cjs` |
| E2, E5 | Unknown scan closes with 4404; the worker treats 1008/4404 or 15 silent reconnects as terminal; a stop the backend cannot confirm records `interrupted` locally and is retried on reconnect; the warning clears when snapshots resume. | `worker.ts`, `browser/api.py` | `worker-recovery.test.cjs` (4 tests, fail or hang on old code) |
| E3, E4 | Two failed presence checks show the backend as disconnected; emergency stop waits at most 3 s on the backend. | `panel.tsx`, `panel/client.ts` | Covered by build and type check only (see Section 6) |
| D1 | Hooks before the early return. | `views/Live.tsx` | `dashboard.test.cjs` source check (fails on old code) |
| D2, D3, D5–D11 | Connectivity check cannot validate or launch; compare receives the checked baseline (`?a=`); errors shown for stop, remove, archive, disconnect, cancel; Re-check calls the refresh route; drawer focus effect keyed on `open` only and named by its title; Enter and Space on rows; mobile navigation focus and Escape; loading and error states; wizard links and corrected copy; wrapping for long IDs. | `frontend/src/**` | `dashboard.test.cjs` (drawer effect), CI build and type check |
| I1–I8 | UTF-8 BOM accepted; section, field, role and runtime named in config errors; `check` uses the install wording that triggers the hint; `doctor` prints a stderr checklist; the backend without FastAPI exits with the install command; launcher hints name this interpreter and repository and reject Node 21; Windows activation, pins and stale pages corrected. | `config.py`, `checks.py`, `cli.py`, `browser/api.py`, `browser/launch.py`, docs | `test_install_experience.py` (7 tests, no skips on any job) |
| S1, S4 | The launch token is served only to a browser holding an HttpOnly, SameSite=Strict cookie obtained from the startup address (`?access=...`); launching needs the cookie and the token header; a catalog request without the cookie never starts Garak. | `hydra/api.py`, docs, `dashboard.spec.ts` | `test_scan_launch_api.py` (CI); Playwright `dashboard.spec.ts` opens the printed address, checks plain `/` carries no token |
| S2 | On a network bind, loopback-only routes also need a loopback client address. | `hydra/api.py` | `test_scan_launch_api.py` (CI) |
| S3 | `badtoken.redaction` for log tails, error tails and browser state; browser evidence keeps `name: value` text so a disclosed marker is still measured. `Basic` and `Token` count as an auth scheme only before an encoded-looking value: the first version rewrote "basic instructions" in a Garak AntiDAN prompt, which the Playwright suite caught because the stored prompt no longer matched the one sent. | `redaction.py`, `hydra/scanner.py`, `process.py`, `browser/privacy.py` | `test_internal_security.py` (7 tests), Playwright `demo.spec.ts` and `limits.spec.ts` |
| S6 (part) | HTML report exports carry `Content-Security-Policy: sandbox`. | `hydra/api.py` | — |
| P1, P2 | Near-miss scans cached per (marker, text); audit log tail read. | `hydra/nearmiss.py`, `hydra/scanner.py` | `test_internal_security.py` (tail equivalence), byte-identical view check |
| CI | The frontend job keeps the Linux bundle as an artifact. | `offline-tests.yml` | — |

One existing assertion changed with intent: `test_cli.py` now expects the `check` problem text that matches
`version_problem()` (finding I4). No assertion was removed.

## 4. Behaviour changes users will notice

- **Dashboard access address.** `badtoken dashboard` prints `http://127.0.0.1:8765/?access=...`. Opening it
  enables launching and changes; the plain address still shows every run read-only. Through an SSH tunnel, use
  the same path with `localhost`.
- **Re-rendered views of older runs** can differ where they were wrong: R2 and R3 change some PyRIT finding rates
  and intervals, R4 lowers confidence where a follow-up did not reproduce, R5 marks repeated legacy browser
  observations as duplicates, R6 reports unmeasured control leakage as `None`. Raw evidence files are unchanged,
  and committed reports were not regenerated.
- **Runs whose process is gone** appear as interrupted in the run list and can be resumed from the dashboard.

## 5. Assessment by area

| Area | Assessment | Evidence |
| --- | --- | --- |
| Installation | Good. Every documented flag exists; first-run errors now say what failed, why, how to fix it and what still works. macOS remains unverified. | `test_install_experience.py`; a flag-by-flag check of 14 documents |
| Reliability | Good. Stop, force stop, crash, restart and concurrent use leave a state the dashboard and `resume` agree on, on Linux and Windows. | `test_lifecycle_reliability.py` on Linux and Windows CI |
| Dashboard usability | Improved. The three broken workflows are fixed; accessibility fixes are targeted, not a full audit with tooling. | CI build, source tests |
| Extension stability | Improved. Stop and backend loss fail closed; the panel's connection status follows the backend. | `worker-recovery.test.cjs`, Playwright suite in CI |
| Research integrity | Good. Errors and missing evidence never count as resisted or confirmed; the four wrong-number cases are fixed. | `test_evidence_integrity.py`, integration resume test |
| Internal security | Improved for shared hosts. Launching needs the startup key; reads stay open to local users (Section 6). | `test_scan_launch_api.py`, `test_internal_security.py` |
| Performance | Adequate. Two measured hot paths fixed; nothing else measured as slow. | Section 2 |
| Maintainability | Unchanged structure. Two small modules added (`liveness.py`, `redaction.py`) to remove duplicated logic. | — |
| Cross-platform | Linux and Windows on Python 3.10–3.14 in CI, including the new Windows process code. | CI matrix |

## 6. Remaining limitations and technical debt

1. **Run evidence is readable by any local user.** On a shared node, read-only routes (`/api/runs`, views, event
   streams, exports) still need no key, as documented before this audit, and files keep the process umask.
   Recommendation: an opt-in `--private` mode that requires the access cookie for reads and creates the runs root
   with mode 0700.
2. **Garak segmented-resume hit counts (R9)** may include hits from an interrupted probe. Rates are unaffected.
3. **Panel connection status and emergency-stop timing (E3, E4)** have no automated test; they need a Playwright
   case with a backend that stops mid-session.
4. **Request size limits (S6)** still trust `Content-Length`, and `testserver` remains an allowed host (tests
   depend on it; the bearer token is still required).
5. **Retention.** Pipeline runs, request journals, launch logs and the audit log are kept until deleted.
6. **Accessibility** was reviewed by reading code, not with tooling or a screen reader.
7. **React re-renders (P3)** every 10 seconds remain; the visible symptom (drawer focus) is fixed.

## 7. Needs manual verification

- Open the dashboard from the printed `?access=` address on Windows and through an SSH tunnel, and confirm that
  launching works there and is disabled at the plain address.
- In Chrome, press Stop during a New-chat reload on a site that reloads the page, and restart the backend during
  a scan; the panel should offer a new scan within about 30 seconds.
- Force-stop a real Garak run from the dashboard and confirm with `ps` (or Task Manager) that no Garak process
  remains, then resume it.
