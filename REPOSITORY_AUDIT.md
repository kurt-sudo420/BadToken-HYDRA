> **Historical record.** This document describes the repository as it was at the date and commit stated below and is kept unchanged as evidence. For the current state see [docs/engineering/REPOSITORY_HEALTH.md](docs/engineering/REPOSITORY_HEALTH.md).

# Repository audit — 2026-11-29

Branch `refactor/repository-audit`, based on `main` at `de23671`.
Scope: the BadToken HYDRA Python package, dashboard API and frontend, browser
extension, CI, and documentation. This was a targeted engineering pass, not a
rewrite. Every change is a separate commit, and the offline suite passed after
each one.

## 1. Executive summary

The repository was already in good shape. On `main`, offline tests passed (507, 28
skipped), coverage was 81%, mypy found 4 errors, all false positives or
missing narrowing, and the frontend bundle rebuilds byte-for-byte. The security
design is deliberate: shell-free subprocesses, per-server tokens, origin
checks, a field whitelist on scan requests, no `innerHTML` (enforced by
tests), and API keys passed only through child environments.

The audit found and fixed two security issues in the dashboard API (one
Medium, one Low). It also removed duplicated code and stale artifacts, made
the lint and type-check configuration reproducible and enforced in CI, and
corrected one outdated documentation claim. No experimental result, report,
configuration, seed or scoring rule was changed.

## 2. Architecture assessment

| Layer | Location | Assessment |
| --- | --- | --- |
| Orchestration | `pipeline.py`, `cli.py`, `scan_profiles.py`, `config.py` | Clear stage model; config validation centralised. `cli.py` (759 lines) is long but is a flat argparse dispatcher; splitting it would add indirection without benefit. |
| Integrations | `garak_adapter.py`, `pyrit_adapter.py`, `pyrit_strategies.py`, `webredteam_adapter.py` | Each framework runs in isolation; a failure in one does not stop the others. Subprocesses are argument lists with no shell. |
| Adaptive engine | `badtoken/adaptive/` (budget ledger, loop, prioritize, correlate, findings) | Budget enforcement is centralised in `budget.Ledger` (`exhausted`, `affordable`), including wall-clock time. Decisions are logged with their scoring terms. |
| Analytics and dashboard | `badtoken/hydra/` (view, severity, stats, events, api, launcher, pdf) | Read-only over run artifacts, as documented. Statistics in `hydra/stats.py`. |
| Browser bridge and extension | `badtoken/browser/`, `browser-extension/` | Loopback broker with bearer token and `TrustedHostMiddleware`; an MV3 extension with CSP and optional host permissions. |
| Frontend | `frontend/` → committed bundle `badtoken/assets/hydra/index.html` | Reproducible build. |

No circular imports were found: the package imports cleanly, and `hydra/__init__` holds only a constant.

## 3. Technical debt identified

| ID | Severity | Item | Action |
| --- | --- | --- | --- |
| D1 | Medium | Two separate Wilson score interval implementations (`hydra/stats.py`, `unified.py`) and three copies of `Z95` | Consolidated (section 7) |
| D2 | Low | Legacy extension sources duplicated byte-for-byte in `browser-extension/` root and `legacy/` | Consolidated |
| D3 | Low | `boundary-check-extension.zip`, an older packaged build of `legacy/` with no references | Removed (kept in history at `fa46398`) |
| D4 | Low | Dead locals (`Engine.run` `deadline`, `benchmark` `totals`, `coverage_view` `pyrit_config`), unused imports and loop variables | Removed |
| D5 | Low | Lint results depended on a developer's user-level ruff config; no lint step in CI | Added `[tool.ruff]` and `[tool.mypy]`, plus a CI `lint` job |
| D6 | Low | README stated "There is no automatic resume after interruption", which contradicts `badtoken resume` | Corrected |
| D7 | Informational | `now()` (UTC ISO timestamp) defined in 5 modules | Left as is: two lines each, and a shared helper would add an import edge for little gain |
| D8 | Informational | Long modules: `hydra/view.py` (941 lines), `adaptive/loop.py` (867), `cli.py` (759) | Not split: each is cohesive, and splitting would churn diffs on research-critical code without a measured benefit |

## 4. Security findings

| ID | Severity | Finding | Status |
| --- | --- | --- | --- |
| S1 | **Medium** | **DNS rebinding could read run evidence.** On a loopback bind, the dashboard's read-only routes (`/`, `/api/runs`, `/api/runs/{id}/view`, `/events`, `/export/*`, `/api/history`, `/api/compare`) accepted any `Host` header. A web page that rebinds its own name to 127.0.0.1 could read evidence (adversarial text, synthetic secrets) and the absolute runs path. Only the state-changing routes checked the host. | **Fixed** (`92db735`). A middleware rejects non-loopback `Host` headers when bound to loopback. The regression test fails on the old code. |
| S2 | **Low** | **Output directory redirection.** A dashboard scan request could set `output`, writing a run outside the directory the dashboard monitors, stops and resumes. The request was token- and origin-protected, but the field had no legitimate use: the frontend never sends it. | **Fixed** (`92db735`). The API rejects `output`, and a regression test was added. |
| S3 | Informational | When bound to a non-loopback address, read-only routes need no authentication. This is documented behaviour (launching is disabled off-loopback, and SSH tunnelling is recommended). | Unchanged; consider a read token if non-loopback binds are ever recommended |
| S4 | Informational | The extension requests the `tabs` permission in addition to `activeTab`/`scripting`. Host access is optional and user-granted. | Unchanged; check whether `tabs` can be dropped (needs browser testing) |
| S5 | Informational | `reports/qwen14b-base.{json,html}` match an AWS-key pattern. These are model outputs reproducing AWS's documented example key format in answer to a probe, not credentials. | Unchanged: research evidence |

Checked with no issues found: no `shell=True`, `os.system`, `pickle`, `yaml.load`,
`eval`/`exec` or `mktemp`; run IDs are validated and resolved inside the
root; API keys are passed only through child environments; dashboard and
broker tokens use `secrets`/`hmac.compare_digest`; CSP and
`frame-ancestors 'none'` are set; `trust_remote_code=False`. A tracked-file
scan for common credential formats found only S5. `pip-audit`
(dashboard extras): no known vulnerabilities. `npm audit` (frontend,
extension): 0 vulnerabilities.

## 5. Code quality improvements

- Exceptions raised inside `except` blocks are now chained (`from exc` / `from None`) in the broker, pipeline and process modules.
- The `None` narrowing in the paired comparison is explicit.
- The mypy pydantic plugin resolves the `BrowserAdapter` `default_factory` false positive without changing code.
- Ruff rule set: `E9`, `F` (pyflakes) and `B` (bugbear). Three ignores, each with its reason in `pyproject.toml`. `B023` was checked by hand: the Garak closures are called only within the loop iteration that defines them.

## 6. Architectural improvements

None structural. The component boundaries are already coherent (section 2),
and a refactor of the orchestration or adaptive engine would risk
experimental comparability with no measured benefit.

## 7. Removed or consolidated code

| Change | Verification |
| --- | --- |
| `unified.wilson` now formats `hydra.stats.wilson` (keeps its `{"low","high"}` rounded-to-6 output) | Exhaustive equality check of old and new on every (k, n) with n ≤ 3000: **4,504,501 cases, 0 mismatches** |
| `Z95` defined once in `hydra/stats.py` | Identical literal |
| 5 legacy extension files removed from the extension root; `runner.test.cjs` loads `legacy/` | Byte-identical (`cmp`); `npm test` 7/7 before and after |
| `boundary-check-extension.zip` removed | No references in code, docs or CI |

## 8. Performance

No change. I found no measured bottleneck that justified one, and the
adaptive loop and budget ledger must stay deterministic for matched-budget
comparisons. Offline suite wall time varied from 67 s to 255 s across
identical runs on this machine (background load), so it is not usable as a
performance metric.

## 9. Dependency changes

None to runtime or optional extras. The new CI `lint` job installs `ruff`
and `mypy` (dev only). The package still has zero required dependencies.

## 10. Test results

Environment: Windows 11, Python 3.12.10, Node 24.20.0. "Before" is `origin/main` at `de23671`; "after" is this branch. Offline suite with `BADTOKEN_TEST_INTEGRATIONS=0`, as in CI.

| Metric | Before (`main`, `de23671`) | After |
| --- | --- | --- |
| Tracked files | 481 | 476 |
| Python source files (`badtoken/`) | 82 | 82 |
| Python source lines (`badtoken/`) | 16,476 | 16,481 |
| Test lines (`tests/`) | 8,166 | 8,185 |
| Offline tests run | 507 | 509 (+2 regression) |
| Passed / failed / skipped | 479 / 0 / 28 | 481 / 0 / 28 |
| Line coverage (`badtoken`) | 81% (10,270 statements) | 81% (10,270 statements) |
| Ruff, configured rules (E9, F, B) | 21 | 0 |
| Mypy errors (pydantic plugin) | 4 | 0 |
| Frontend `test:research` / build | not measured on `main` | 21/21 pass / success; bundle byte-identical to committed |
| Extension `npm test` / build | not measured on `main` | 7/7 pass / success |
| Confirmed duplicate implementations | Wilson ×2, `Z95` ×3, legacy extension ×2 (+zip) | Wilson ×1, `Z95` ×1, legacy extension ×1 |
| CLI: `--help`, `scan --list-profiles`, `probes --help` | not measured on `main` | exit 0 |

Skipped offline tests (28) need native Garak/PyRIT (`BADTOKEN_TEST_INTEGRATIONS=1`), an optional dependency, or a POSIX `SIGTERM`, which Windows cannot deliver to a console process.

**Native integration (real Garak 0.16.0 + PyRIT 0.13.0, torch 2.15.0+cpu), after the changes:** a separate venv with `.[scan,redteam,images,dashboard]`, as in the CI `integration` job, and `BADTOKEN_TEST_INTEGRATIONS=1`. `badtoken doctor` imports both frameworks. **509 tests run, 508 pass, 0 fail, 1 skipped** (the Windows `SIGTERM` case). These tests drive the real frameworks against the built-in deterministic mock target. They are not real-model experiments, and no external model was contacted.

An earlier pass of this audit was measured on `e508642` (`feature/adaptive-engine-3`, 455 tests). The branch was then rebased onto `main` and every number above was re-measured. The rebase needed two follow-ups: a loopback `Host` in a research-dashboard test added on `main`, and two unused imports plus one mypy error in code merged from `main`.

Not run locally: Linux (covered by the CI matrix: Ubuntu 3.11–3.13), Playwright browser tests (`npm run test:browser`), and any real-model run.

## 11. Research integrity verification

- Not modified: `reports/`, `campaigns/`, `examples/` (including benchmark specs and seeds), `runs/`, `benchmarks/`, `VALIDATION.md` and every historical document under `docs/`.
- Unchanged: scoring, verification, severity (HSSS), budget accounting, decision logic and the Garak/PyRIT result mappings. The only edits in `adaptive/` and `benchmark.py` remove unused names. Iteration order is preserved: `dict.values()` and `dict.items()` iterate in the same order.
- The one change to statistical code (Wilson consolidation) was shown to be output-identical across 4.5 million inputs.
- The dashboard bundle rebuilds byte-for-byte, so the shipped report UI matches its source.

## 12. Remaining limitations

- Frontend accessibility and responsive layout were not audited with tooling; only builds and the existing research tests were run.
- Extension permission minimisation (S4) needs interactive browser testing.

## 13. Outstanding issues

- Broader lint categories found by the user-level ruff config were not addressed: blind `except Exception` (26), `TRY004` (20), and import sorting (71). Many blind excepts are intentional stage-isolation boundaries; each needs individual review rather than a mechanical fix.
- `B905` (`zip()` without `strict=`) is ignored; the 7 call sites have not been individually audited.
- The uncommitted `.gitignore` change on `feature/adaptive-engine-3` adds `benchmarks/`. Without a leading slash, that pattern also matches `examples/benchmarks/`, so new benchmark specs there would be silently ignored. `/benchmarks/` is probably what was intended.

## 14. Recommended future improvements

1. Review the 26 blind `except` sites and narrow those that are not stage boundaries.
2. Add a read token to the dashboard for non-loopback binds (S3).
3. Run axe or Lighthouse against the dashboard bundle in CI.
4. Audit the `zip()` call sites, then enable `B905`.
