# Final repository audit — 2026-12-15

Branch `claude/repository-stabilization`, based on `main` at `93ca659` (2026-12-14). The starting
measurements are in [REPOSITORY_BASELINE.md](REPOSITORY_BASELINE.md). This audit covers general
software engineering and defensive quality only: no offensive capability, attack throughput or
assessment behavior was changed, no historical result was edited, and no public version number was
changed.

## 1. Executive summary

The repository's code was in good shape, but what it **shipped** and what CI **checked** were not.
The installed wheel could not map findings to MITRE ATLAS because a data file was missing; the release
archive picked up untracked local files and left out the frontend, extension, research evidence and
CI configuration; 68 of the 96 skipped tests never ran in CI because their light dependencies were not
installed; Python 3.10 was advertised but untested; and one test failed intermittently under load.

All of these are fixed, each with a regression test or a CI check, in the focused commits listed in Section 5. Release
archives are now built from the files committed at one Git revision, with an inventory and checksums,
and are byte-reproducible (the sdist excepted, documented). CI now runs Python 3.10–3.14 with the test
dependencies installed, Windows on three Python versions, a wheel install in a clean environment, a
Windows rebuild of the committed dashboard, and a documentation link check, and it fails if tests start
skipping for a new reason.

Documentation was reorganized: a shorter README, the usage reference moved unchanged to
`docs/USER_GUIDE.md`, seven engineering guides, contribution and security policies, a changelog,
templates, and labels on historical documents.

Not done here, by design: UI and accessibility changes to the dashboard and extension wait for the open
redesign pull request (#49); large Python modules are documented with split plans but not refactored;
the license is the owner's decision. Windows results come from CI and are reported in the pull request
once it has run.

**Release readiness:** ready for an internal or pre-release build once this branch's CI is green.
A public release needs the owner to choose a license first (see [Section 9](#9-outstanding-decisions)).

## 2. Before and after

Measured values only. "Before" is `main` at `93ca659`; "after" is this branch measured in a clean clone
on Linux. Rows marked *CI* are reported from GitHub Actions on the pull request, not measured locally.

| Measure | Before | After |
| --- | --- | --- |
| Python tests discovered | 588 | 631 (43 new) |
| Python 3.10–3.14, test extra installed: passed / failed / skipped | not run in CI (3.13 locally: 555 / 0 / 33) | 0 failed on each; 598 / 0 / 33 on 3.10 and 3.14, 597 / 0 / 34 on 3.11–3.13 (the extra skip: a lifecycle test found its two ports busy while seven suites ran at once) |
| Python 3.10 and 3.14, no extras: passed / failed / skipped | 491 / 0 / 97 and 492 / 0 / 96 | 535 / 0 / 96 on both |
| Flaky failures in parallel runs of the whole suite | 3 failures in 10 suite runs (same test) | 0 in 29 suite runs |
| Skips that hid a missing light dependency in CI | 68 per Linux job | 0 (5 remaining dependency skips are Garak/PyRIT, by design) |
| Frontend tests | 21 of 21 pass | 21 of 21 pass |
| Extension tests | 39 of 39 pass | 39 of 39 pass |
| Windows CI coverage | Python 3.11, no extras: 588 run, 91 skipped | Python 3.10, 3.11, 3.14 with the test extra, plus 7 portability tests and a Windows dashboard rebuild (*CI*) |
| Python versions in CI | 3.11–3.14 | 3.10–3.14 |
| Ruff findings | 0 | 0 |
| Mypy errors | 0 in 89 files | 0 in 89 files |
| Broken relative documentation links | 1 | 0 |
| Known packaging defects | 5 (Section 3.1 of the baseline) | 0 |
| Wheel | 606,784 bytes, 101 entries, missing `atlas_data.json` | 617,038 bytes, 102 entries, includes it; byte-identical across builds |
| Dashboard bundle reproducibility | Identical on LF checkouts; 15 bytes larger from a CRLF checkout | Identical on LF and on `core.autocrlf=true` checkouts (Linux, measured); Windows *CI* |
| Dashboard bundle size | 718,026 bytes | 718,026 bytes (unchanged) |
| Release archive | One source ZIP: 10,344,256 bytes, 291 entries, including an untracked file and missing 255 tracked files; not reproducible across clones | At commit `f5f3c27`: source ZIP 9,878,171 bytes, 441 entries; research ZIP 7,088,248 bytes, 130 entries; dashboard ZIP 196,531 bytes, 2 entries; every tracked file in exactly one of the source and research archives; reproducible |

## 3. Findings by severity

**High**

- F-01: the wheel omitted the ATLAS taxonomy, so ATLAS mapping failed after a normal install.
- F-02, F-03: the source archive included untracked files and omitted 255 tracked files.

**Medium**

- F-04: release archives were not reproducible across checkouts.
- F-05: a process-liveness test failed intermittently under load.
- F-06: a Windows CRLF checkout changed the committed dashboard bundle.
- F-07, F-08, F-09, F-12: CI skipped 68 tests silently, did not test Python 3.10, did not build or install
  the wheel or check links and generated assets, and could not show a rise in skips.
- F-11: documentation linked to evidence that was never committed.
- F-13: a browser that failed to start, crashed or hung looked like an empty page to the report tests.
- F-15: there is no license.
- F-23, F-24: large modules are hard to change safely.

**Low**

- F-10, F-14, F-16 to F-22, F-25 to F-31: see the register.

## 4. Root causes

1. **CI tested the checkout, not the product.** Every job used an editable install, so data files that
   setuptools did not package, and release-archive contents, were never exercised (F-01 to F-04).
2. **The release script walked the disk.** It used the working tree and file modification times instead
   of the Git tree and commit time (F-02 to F-04, F-14).
3. **Optional dependencies were optional in CI too.** Tests correctly skip without `fastapi`, `httpx` or
   `jsonschema`, but CI never installed them, and a skip looks like a pass (F-07, F-12).
4. **Platform behavior was not pinned.** Line endings for build inputs were left to Git's per-machine
   settings (F-06).
5. **A test raced process start-up.** `/proc/<pid>/cmdline` can read empty right after a child starts;
   under load the test read it in that window (F-05).

## 5. Changes

Each line is one commit, in order.

| Commit subject | Findings |
| --- | --- |
| Record the repository baseline and add an offline documentation link checker | baseline |
| Ship the MITRE ATLAS taxonomy in the wheel | F-01 |
| Mark the missing v0.5 real-app evidence as unavailable | F-11 |
| Build release archives from the Git tree of one revision | F-02, F-03, F-04, F-14 |
| Keep dashboard build input and bundle LF on every platform | F-06 |
| Wait for the live garak child to start before checking its command line | F-05 |
| Report browser start, timeout and crash failures in the report UI tests | F-13 |
| Add a test runner that counts every outcome and groups skips by cause | F-12 |
| Cover non-ASCII paths, stdin, tree kills and doctor on every platform | Windows coverage |
| Add test and dev extras and document what "all" installs | F-17, F-18 |
| Test Python 3.10 to 3.14 with extras, Windows on three versions, and packaging | F-07, F-08, F-09 |
| Run the browser extension workflow on pushes to main | F-10 |
| Ignore secrets, browser profiles and CI output; stop ignoring committed evidence | F-21 |
| Shorten the README and move the usage reference to docs/USER_GUIDE.md | F-26 |
| Add architecture, development, testing, compatibility and troubleshooting guides | F-18, F-29 |
| Add contribution and security policies, a changelog, and issue and PR templates | F-16 |
| Count skips for busy local resources separately from missing dependencies | F-31 |
| Label historical audits and add the final audit and repository health pages | F-27 |

## 6. Files

New: `scripts/run_tests.py`, `scripts/check_doc_links.py`, `scripts/check_generated_assets.py`,
`scripts/release_manifest.json`, `tests/test_package_data.py`, `tests/test_release_packaging.py`,
`tests/test_portability.py`, `tests/test_run_tests_script.py`, `docs/USER_GUIDE.md`,
`docs/engineering/*.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md`,
`.github/pull_request_template.md`, `.github/ISSUE_TEMPLATE/*.md`.

Changed: `pyproject.toml` (package data, `test` and `dev` extras; no version or dependency change),
`scripts/build_release.py` (rewritten), `.gitattributes`, `.gitignore`, both workflows,
`tests/test_resume.py`, `tests/test_report_ui.py`, `README.md`, `docs/HYDRA_LIVE_REAL_APPS.md` (one
line), and a one-paragraph "historical record" label at the top of `REPOSITORY_AUDIT.md`,
`DEVELOPMENT_LEDGER.md`, `VALIDATION.md`, `docs/AUDIT_2026-11-16.md`, `docs/HYDRA_2_1_ENGINEERING.md`
and `docs/HYDRA_LIVE_READINESS.md` (their content is otherwise unchanged).

Not touched: anything under `badtoken/` except tests' expectations of it, `frontend/`,
`browser-extension/`, `research/`, `reports/`, `campaigns/`, `examples/`, and all evidence files. The
CI and `.gitattributes` changes affect `frontend/` and `browser-extension/` builds; see Section 8.

## 7. Regression tests and validation

New tests, all synthetic and offline:

| Test | Guards against |
| --- | --- |
| `test_package_data` | A non-Python file under `badtoken/` not declared as package data (fails on the old `pyproject.toml`) |
| `test_release_packaging` (21 tests) | Untracked, ignored or temporary files in archives; missing required files; unexpected files; unsafe or non-portable paths; non-reproducible output; archives that do not extract, import or run `--help` outside the checkout; broken documentation links inside archives; dashboard archive differing from the committed bundle |
| `test_portability` (7 tests) | Non-ASCII and space-containing paths for configuration and reports, UTF-8 atomic writes, child scripts in such paths, children blocking on standard input, timeouts that leave grandchildren running (confirmed to fail when only the direct child is killed), `doctor` output |
| `test_report_ui` helper tests (6) | Browser start failures, timeouts, non-zero exits and empty output reported as such; profile removed in every case |
| `test_run_tests_script` (6) | Outcome counting, skip categories, skip budgets, JSON and Markdown output |
| `test_resume` (changed) | The flaky liveness check; now waits for the child's readiness signal |

Validation run for this audit (clean clone, Linux x86_64, fresh environments):

| Check | Result |
| --- | --- |
| `run_tests.py`, test extra, Python 3.10.20 / 3.11.18 / 3.12.3 / 3.13.18 / 3.14.6, seven suites at once | 631 run and 0 failed on each; 598 passed / 33 skipped on 3.10 and 3.14, 597 / 34 on 3.11–3.13 (one "environment" skip: ports busy) |
| `run_tests.py`, no extras, Python 3.10.20 and 3.14.6 | 631 run, 535 passed, 0 failed, 96 skipped on each |
| Ruff, mypy | 0 findings, 0 errors |
| `npm ci`, `npm run test:research`, `npm run build`, `check_generated_assets.py` (frontend) | 21/21 pass; bundle identical (718,026 bytes) |
| `npm ci`, `npm test`, `npm run build` (extension) | 39/39 pass; 11 files, 1,055,637 bytes |
| Wheel built twice; `twine check --strict`; installed in a clean venv; `atlas.taxonomy()`; `badtoken --help` | Identical; passed; loads; runs |
| `build_release.py --with-python --with-extension`, twice; `sha256sum -c` | All artifacts identical except the sdist; checksums verify |
| `check_doc_links.py` | 0 broken |
| Flaky-test check: 5 versions × 3 rounds of the full suite in parallel, then two rounds of 7 suites in parallel | 0 failures of the fixed test in 29 suite runs |

**Not run locally**, and why:

- Windows: no Windows machine here. The Windows jobs, the portability tests on Windows and the Windows
  dashboard rebuild run in CI on the pull request.
- Real-browser rendering (`BrowserRenderTests`, 5 tests) and the extension's Playwright tests: no Chrome
  or Edge here and the Playwright browser download is blocked. Both run in CI on Linux; rendering also on
  Windows.
- Garak/PyRIT integration tests: they need the heavy `scan`/`redteam` stacks; they run unchanged in the
  `integration` and `integration-py314` jobs.
- macOS: not available here or in CI.

## 8. Limitations and merge notes

- **Redesign pull request #49.** It rebuilds `badtoken/assets/hydra/index.html` and changes `frontend/`
  and `browser-extension/`. This branch does not touch those sources. After both merge, rebuild the bundle
  from a clean `npm ci`; the `frontend` and `dashboard-windows` jobs check it. The new `.gitattributes`
  rules (LF for `frontend/index.html` and the bundle) apply to #49's files too.
- **CRLF files.** `badtoken/hydra/pdf.py` and three files in `frontend/src/views/` are stored with CRLF.
  Renormalizing them now would conflict with #49, so they were left (F-22).
- **sdist** bytes differ between builds; contents are identical (F-28).
- Release archives depend on Python's `zlib` for compressed bytes; the per-file SHA-256 inventory in
  `RELEASE_INFO.json` does not.
- No performance claims are made. Sizes in Section 2 are the only performance-related measurements.

## 9. Outstanding decisions

| Decision | Why it matters | Options |
| --- | --- | --- |
| License (F-15) | Without one, nobody else may legally reuse, modify or redistribute the code, and contributions have no stated terms | Choose a license and add `LICENSE`; check that it is compatible with Garak (Apache-2.0) and PyRIT (MIT) if they are ever redistributed |
| Versioning policy (F-29) | Three independently versioned components with no stated rules | Adopt or change the recommendation in [COMPATIBILITY.md](COMPATIBILITY.md#versioning) |
| Private vulnerability reporting (F-30) | `SECURITY.md` points to GitHub's private reporting, which must be enabled in repository settings | Enable it, or give another private contact in `SECURITY.md` |
| Local paths in historical logs (F-20) | Two committed research logs contain a Windows user name and local directory paths in 23 lines | Keep as evidence, or redact in a separate, clearly labeled commit |

## Findings register

Status values: Fixed and verified · Fixed, verification pending · Partially resolved · Blocked ·
Requires owner decision · Accepted limitation · No longer applicable.

| ID | Category | Severity | Description | Evidence | Root cause | Resolution | Verification | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| F-01 | Packaging | High | Wheel omits `badtoken/hydra/atlas_data.json` | Clean-venv wheel install: `atlas.taxonomy()` raised `FileNotFoundError` | No package-data pattern for `hydra/*.json`; CI used editable installs | Declared it; test that every data file is declared; CI installs the wheel | Test fails on old `pyproject.toml`, passes now; clean-venv install loads the data | Fixed and verified |
| F-02 | Packaging | High | Source archive includes untracked files | Untracked placeholder appeared in the archive | Script walked the disk with `rglob` | Builder reads the Git tree of one revision | Fixture test with untracked and ignored files | Fixed and verified |
| F-03 | Packaging | High | Source archive omits 255 tracked files | Diff against `git ls-files` | Hard-coded directory list | Manifest with source and research archives covering the tree | Test: every tracked file in exactly one archive | Fixed and verified |
| F-04 | Reproducibility | Medium | Archives differ between clones | Timestamps from file mtimes | Disk metadata in archive | Commit time, sorted entries, fixed modes | Two builds identical; test builds twice | Fixed and verified |
| F-05 | Tests | Medium | `test_live_child_reports_only_a_running_garak_on_this_host` flaky | 3 failures in 10 parallel suite runs; instrumented: child alive, `/proc` cmdline empty | Read cmdline before the child had started its program | Child signals readiness first; negative case uses its own child | 0 failures in 29 parallel suite runs | Fixed and verified |
| F-06 | Reproducibility | Medium | CRLF checkout changes the dashboard bundle | 718,041 vs 718,026 bytes reproduced with CRLF input | Vite copies template line endings; no `.gitattributes` rule | LF rules for template and bundle; byte check against the committed blob | Linux `core.autocrlf=true` clone: identical; Windows CI job added | Fixed, verification pending |
| F-07 | CI | Medium | 68 tests never ran in CI | Baseline skip analysis | Light test dependencies not installed in CI | `test` extra installed in Linux and Windows jobs | Locally 33 skips with the extra; CI on the PR | Fixed, verification pending |
| F-08 | CI | Medium | Python 3.10 advertised but untested | Workflow matrix | Not in the matrix | Added (Linux, Windows, no-extras job) | Local 3.10 runs pass; CI on the PR | Fixed, verification pending |
| F-09 | CI | Medium | No wheel/sdist build, link check or generated-asset check | Workflow files | Not configured | `package`, `docs`, `frontend` check and `dashboard-windows` jobs | Same commands pass locally; CI on the PR | Fixed, verification pending |
| F-10 | CI | Low | Extension workflow skipped on pushes to `main` | Workflow triggers | Pull-request trigger only | Push trigger; slow `real-llm` job stays PR-only | Runs after merge | Fixed, verification pending |
| F-11 | Documentation | Medium | Link to v0.5-real evidence that never existed | Link checker; full history search | Evidence never committed | Text says the evidence is unavailable; no replacement evidence substituted | Link checker: 0 broken | Fixed and verified |
| F-12 | Tests | Medium | More skips look like passes | Unittest prints one total | No categorization | `run_tests.py` with categories, budgets, JSON, job summary | Unit tests; local runs | Fixed, verification pending |
| F-13 | Tests | Medium | Browser failures looked like an empty DOM; profiles could leak | Old helper ignored exit status | `subprocess.run` without status or cleanup | `render_dom` with typed errors, process-group kill, profile removal | Stub tests pass; real-browser tests run in CI | Fixed, verification pending |
| F-14 | Release | Low | No inventory, checksums or commit record | Archive contents | Not implemented | `RELEASE_INFO.json`, `SHA256SUMS`, `release-manifest.json` | `sha256sum -c` passes; tests read them | Fixed and verified |
| F-15 | Governance | Medium | No license | No `LICENSE` file | Not chosen | Documented; no license selected | — | Requires owner decision |
| F-16 | Governance | Low | No contributing, security, changelog or templates | File listing | Not written | Added | Files present; links resolve | Fixed and verified |
| F-17 | Dependencies | Low | Test and lint tools undeclared | Only in CI commands | Not declared | `test` and `dev` extras | Fresh `.[test]` and `.[dev]` installs used for validation | Fixed and verified |
| F-18 | Dependencies | Low | `[all]` silently excludes dashboard and browser | `pyproject.toml` | Undocumented intent | Kept; documented in `pyproject.toml` and COMPATIBILITY.md | Review | Fixed and verified |
| F-19 | Dependencies | Low | No Node `engines` declaration | `package.json` files | Not declared | Node 22 documented; field deferred to avoid conflicting with #49 | — | Partially resolved |
| F-20 | Privacy | Low | Historical logs contain a Windows user name and local paths | 23 lines in two `research/validation/artifacts/*.log` files | Logs committed as captured | Not changed (evidence) | — | Requires owner decision |
| F-21 | Hygiene | Low | Committed evidence logs matched `*.log` ignore rule | `git ls-files -ci --exclude-standard` | Broad ignore rule | Exception added; secrets, profiles and CI output ignored | Command now lists nothing | Fixed and verified |
| F-22 | Hygiene | Low | Four source files stored with CRLF | `git ls-files --eol` | Committed from Windows | Left to avoid conflicts with #49; documented | — | Accepted limitation |
| F-23 | Maintainability | Medium | Large Python modules (`report.js`, `browser/api.py`, `hydra/view.py`, `cli.py`) | Line counts | Growth | Split plans in ARCHITECTURE.md; not refactored to keep this change reviewable and behavior-preserving | — | Accepted limitation |
| F-24 | Maintainability | Medium | Large UI components (`panel.tsx`, `BrowserScanner.tsx`) | Line counts | Growth | Deferred to the redesign | — | Blocked |
| F-25 | UX/accessibility | Low | Dashboard and extension UX and accessibility review | Phase 9 scope | UI under redesign in #49 | Deferred until #49 lands | — | Blocked |
| F-26 | Documentation | Low | README mixed setup with 300 lines of reference | 470-line README | Growth | Short README; reference moved verbatim | Link checker | Fixed and verified |
| F-27 | Documentation | Low | Historical audits read as current | Document headers | No label | One-paragraph label added, content unchanged | Diff shows two added lines per file | Fixed and verified |
| F-28 | Release | Low | sdist bytes differ between builds | Two builds, different SHA-256, identical file contents | setuptools writes build-time directory entries and gzip time | Documented in RELEASING.md | Measured | Accepted limitation |
| F-29 | Governance | Low | No versioning policy | Three independent versions | Undocumented | Recommendation documented; no version changed | — | Requires owner decision |
| F-30 | Governance | Low | Private vulnerability reporting may not be enabled | Cannot be checked from here | Repository setting | SECURITY.md gives a fallback | — | Requires owner decision |
| F-31 | Tests | Low | A lifecycle test skips when two HYDRA ports are busy | Seen with 7 suites in parallel | Fixed local ports | Counted as an "environment" skip, not a missing dependency | Unit test | Accepted limitation |

## Roadmap

| Priority | Item | Effort |
| --- | --- | --- |
| Blocker for a public release | Choose and add a license (F-15) | Owner decision, then minutes |
| High | Confirm this branch's Windows and packaging CI jobs are green; record the Windows numbers in REPOSITORY_HEALTH.md | Under an hour |
| High | After #49 merges: rebuild the bundle, renormalize the four CRLF files, add Node `engines` (F-19, F-22) | 1–2 hours |
| Medium | Characterization tests then split `badtoken/cli.py` by command group and `badtoken/browser/api.py` into validation and routes (F-23) | 1–2 days each |
| Medium | UX and accessibility review of the redesigned dashboard and extension (F-25), including keyboard paths and contrast | 1–2 days |
| Medium | Decide on redacting local paths in historical logs (F-20) | Owner decision |
| Long term | macOS CI job; coverage reporting in CI with a floor | Half a day each |
| Long term | Retire or bundle the legacy report (`report.js`) once the HYDRA dashboard covers its views | 2–3 days |
| Optional | Make the sdist reproducible (custom sdist step or newer setuptools behavior) (F-28) | Half a day |
