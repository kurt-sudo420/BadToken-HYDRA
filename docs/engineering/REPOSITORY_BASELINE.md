# Repository baseline — 2026-12-15

This is the measured starting point for the repository stabilization branch.
Every figure below was measured on the starting commit, in a clean checkout,
before any change on the branch. Later results are in
[FINAL_REPOSITORY_AUDIT.md](FINAL_REPOSITORY_AUDIT.md).

| Item | Value |
| --- | --- |
| Starting commit | `93ca6590ef5bf1590420923ccd381f59f0157df5` (`main`, "Merge pull request #48 from kurt-sudo420/fix/windows-framework-readiness", 2026-12-14) |
| Measurement environment | Linux x86_64 container; CPython 3.10.20, 3.11.18, 3.12.3, 3.13.18, 3.14.6 (separate `uv` virtual environments); Node 22.23.5, npm from Node 22 |
| Not available locally | Windows, macOS, a GPU, Garak/PyRIT native integration runs, a system Chrome/Edge |
| Earlier reports read | `REPOSITORY_AUDIT.md` (2026-11-29), `VALIDATION.md`, `DEVELOPMENT_LEDGER.md`, `docs/AUDIT_2026-11-16.md`, `docs/HYDRA_2_1_ENGINEERING.md`, both CI workflows |
| Repository instructions | No `AGENTS.md` or `CLAUDE.md` in the repository |

## 1. Inventory

### 1.1 Tracked files by top-level directory

`git ls-files` lists **545** tracked files (37,814,197 bytes).

| Directory | Files | Bytes | Lines | Role |
| --- | ---: | ---: | ---: | --- |
| `research/` | 119 | 8,084,166 | 45,991 | Research protocols, validation studies and raw evidence archives |
| `badtoken/` | 97 | 2,029,777 | 23,165 | Python package (CLI, pipeline, adapters, adaptive engine, dashboard API, browser bridge, offline report assets) |
| `docs/` | 77 | 9,139,466 | 31,883 | User and engineering documentation, screenshots, historical evidence |
| `frontend/` | 67 | — | — | Dashboard (React 18, Vite 6, Tailwind 4) built into `badtoken/assets/hydra/index.html` |
| `tests/` | 55 | 595,531 | 10,873 | Python `unittest` suite |
| `browser-extension/` | 53 | — | — | HYDRA Live MV3 extension (React 18, Vite 6) with Node and Playwright tests |
| `examples/` | 27 | 40,126 | 1,165 | Example configurations, benchmark specs, real-LLM chatbot fixtures |
| `scripts/` | 17 | 71,294 | 1,271 | Release, research validation, campaign, preview and platform launch scripts |
| `reports/` | 10 | — | — | Historical published scan reports (research evidence) |
| `campaigns/` | 8 | — | — | Campaign definition for the Qwen 2.5 abliteration study |
| `javascript-chat-check/` | 3 | — | — | Standalone legacy chatbot check |
| `.github/` | 2 | — | — | Two GitHub Actions workflows |
| root | 10 | — | — | README, audits, validation record, ledger, packaging and environment files |

Python: 19,036 lines in `badtoken/**/*.py`, 9,675 lines in `tests/*.py`.
TypeScript/JavaScript sources: `frontend/src` 60 files (6,720 lines),
`browser-extension/src` 20 files (2,859 lines).

### 1.2 Largest source files (lines, excluding the generated bundle)

| File | Lines |
| --- | ---: |
| `badtoken/assets/report.js` | 1,365 |
| `badtoken/browser/api.py` | 954 |
| `badtoken/hydra/view.py` | 941 |
| `badtoken/adaptive/loop.py` | 889 |
| `badtoken/cli.py` | 777 |
| `browser-extension/src/panel.tsx` | 715 |
| `badtoken/hydra/scanner.py` | 691 |
| `badtoken/hydra/api.py` | 658 |
| `badtoken/pipeline.py` | 644 |

Largest tracked binaries: `research/validation/artifacts/efficiency-study-001/raw-evidence.zip`
(6.1 MB) and the published hit logs under `reports/` (up to 4.3 MB each). These
are historical research evidence and are out of scope for change.

### 1.3 Entry points

| Component | Entry point |
| --- | --- |
| CLI | `badtoken` → `badtoken.cli:main` (also `python -m badtoken`, `python badtoken.py`) |
| Browser bridge | `hydra-live` → `badtoken.browser.launch:main`; native host `hydra-live-host` → `badtoken.browser.native_host:main` |
| Dashboard API | `badtoken hydra serve` (FastAPI/uvicorn, optional `[dashboard]` extra) |
| Offline report | `badtoken/reports.py` + `badtoken/assets/report.{html,css,js}`, dashboard bundle `badtoken/assets/hydra/index.html` |
| Dashboard frontend | `frontend/index.html` → `frontend/src/main.tsx` |
| Extension | `browser-extension/manifest.json`, `panel.html` → `src/panel.tsx`, `src/worker.ts`, content scripts |
| Release script | `scripts/build_release.py` |
| Windows launcher | `scripts/windows/hydra-live.cmd` (kept CRLF by `.gitattributes`) |

### 1.4 Version declarations

| Location | Version |
| --- | --- |
| `pyproject.toml` `[project].version` | 0.2.0 |
| `badtoken/__init__.py` `__version__` | 0.2.0 |
| `frontend/package.json` | 2.0.0 |
| `browser-extension/package.json` | 0.5.5 |
| `browser-extension/manifest.json` | 0.5.5 |

The package and `__version__` agree, as do the extension's `package.json` and
manifest. The three components carry independent version numbers; no document
states that policy.

## 2. Tests

### 2.1 Python offline suite (as CI runs it: base install, `BADTOKEN_TEST_INTEGRATIONS=0`)

Command: `python -m unittest discover -s tests` after `pip install -e .`.

| Python | Run | Passed | Failed | Skipped | Exit |
| --- | ---: | ---: | ---: | ---: | --- |
| 3.10.20 | 588 | 491 | 0 | 97 | 0 |
| 3.11.18 | 588 | 491 | **1** | 96 | 1 |
| 3.12.3 | 588 | 490 | **1** | 97 | 1 |
| 3.13.18 | 588 | 492 | 0 | 96 | 0 |
| 3.14.6 | 588 | 492 | 0 | 96 | 0 |

The five versions ran concurrently. The two failures are the same test,
`test_resume.GarakResumeTests.test_live_child_reports_only_a_running_garak_on_this_host`
(`None != <pid>`), and did not reproduce when run alone: a flaky test, analysed in
the final audit (finding F-05). The skip count differed by one between versions in that concurrent run (96 or
97). A serial, verbose rerun on 3.12 skipped 96 with the same reasons as 3.13,
so the extra skip comes from a test that skips itself at run time under load; it
was not traced further. The categories below are from a verbose serial 3.13 run.

Skip reasons (3.13, base install, 96 skipped):

| Reason | Count | Category |
| --- | ---: | --- |
| `needs badtoken[browser] and httpx` | 22 | missing optional dependency |
| `Browser optional dependencies` | 20 | missing optional dependency |
| `dashboard optional dependencies` | 12 | missing optional dependency |
| `needs badtoken[browser,dashboard] and httpx` | 7 | missing optional dependency |
| `jsonschema not installed` / `fastapi not installed` / `browser backend dependencies required` / `browser extras` | 7 | missing optional dependency |
| `Set BADTOKEN_TEST_INTEGRATIONS=1 …` (several spellings) | 20 | native integration, opt-in |
| `Native Garak/PyRIT integration environment required` | 2 | native integration, opt-in |
| `Chrome/Edge not found …` / `no Chromium-family browser available` | 5 | browser binary not present |
| `Windows standard input isolation` | 1 | platform-specific |

**68 of the 96 skips (71%) are tests whose only requirement is a lightweight
optional dependency** (`fastapi`, `uvicorn`, `httpx`, `jsonschema`). CI's
`unittest` and `windows` jobs install only the base package, so these tests never
run there.

With `pip install -e ".[dashboard,browser]" httpx jsonschema` on 3.13 the same
suite runs **588 tests: 555 passed, 0 failed, 33 skipped**; every remaining skip is
a native-integration opt-in, a missing browser binary, or a platform condition.

Coverage (3.13, extras installed, `coverage run --source=badtoken`): **82%** of
12,006 statements.

### 2.2 Latest CI on the starting commit

Run `49442884148` ("Offline regression tests", push to `main` at `93ca659`): all
10 jobs succeeded — `unittest` 3.11/3.12/3.13/3.14, `lint`, `windows`, `frontend`,
`integration`, `integration-py314`, `research-fixtures`. The `windows` job log
reports **588 run, 91 skipped**; 64 of those skips are the optional-dependency
skips above, and the job also skipped the Windows `SIGTERM` case. The "Browser
extension" workflow (`browser`, `real-llm`) runs on pull requests only; its latest
run (`49439001732`, PR #48) succeeded.

Gaps visible in the workflow files:

- Python 3.10 is advertised (`requires-python = ">=3.10,<3.15"`) but is not in any CI job.
- No job builds or installs the wheel or source distribution; every job uses an editable install.
- No job checks documentation links, the release archive, or that the committed dashboard bundle matches its source.
- The extension workflow runs only on pull requests, so a push to `main` does not run the extension's unit tests.

### 2.3 JavaScript suites

| Suite | Command | Result |
| --- | --- | --- |
| Dashboard | `npm ci && npm run test:research` (`frontend/`) | 21 tests, 21 passed |
| Dashboard build | `npm run build` (`tsc --noEmit && vite build`) | success |
| Extension | `npm ci && npm test` (`browser-extension/`) | 39 tests, 39 passed |
| Extension build | `npm run build` | success, 11 files, 1,055,637 bytes in `dist/` |
| Extension Playwright | `npm run test:browser` | not run locally (needs a Playwright Chromium download); runs in the PR workflow |

### 2.4 Lint and type checks

| Check | Command | Result |
| --- | --- | --- |
| Ruff 0.17.7 (repo rules `E9,F,B`) | `ruff check badtoken tests scripts badtoken.py` | 0 findings |
| Mypy 2.4.1 (pydantic plugin) | `mypy badtoken` | 0 errors in 89 files |
| Dashboard TypeScript | `tsc --noEmit` (in `npm run build`) | 0 errors |
| Extension TypeScript | `tsc --noEmit` (in `npm run build`) | 0 errors |

## 3. Build and packaging

| Artifact | Command | Result |
| --- | --- | --- |
| Dashboard bundle | `npm run build` on Linux with LF input | 718,026 bytes, byte-identical to the committed `badtoken/assets/hydra/index.html` |
| Wheel | `python -m build` | `badtoken-0.2.0-py3-none-any.whl`, 606,784 bytes, 101 entries; `twine check` passes |
| Source distribution | `python -m build` | `badtoken-0.2.0.tar.gz`, 720,358 bytes, 169 entries (package and `tests/` only) |
| Portable source archive | `python scripts/build_release.py` | `dist/badtoken-0.2.0-source.zip`, 10,344,256 bytes, 291 entries |

### 3.1 Confirmed packaging defects

1. **The wheel omits `badtoken/hydra/atlas_data.json`.** `[tool.setuptools.package-data]`
   lists no `hydra/*.json` pattern. In a fresh virtual environment with the wheel
   installed (not editable), `badtoken.hydra.atlas.taxonomy()` raises
   `FileNotFoundError: …/site-packages/badtoken/hydra/atlas_data.json`. Every
   dashboard view that maps findings to MITRE ATLAS calls it. CI never installs
   the wheel, so the suite passes against the editable checkout.
2. **The source ZIP collects untracked files.** With an untracked
   `reports/UNTRACKED_PLACEHOLDER.txt` in the working tree, the archive contained
   `badtoken-0.2.0/reports/UNTRACKED_PLACEHOLDER.txt`. The script walks
   directories on disk (`rglob`) rather than reading the Git index.
3. **The source ZIP omits tracked source projects.** Compared with `git ls-files`,
   the archive was missing 119 `research/`, 67 `frontend/`, 53
   `browser-extension/`, 8 `campaigns/`, 3 `javascript-chat-check/`, 2 `.github/`
   and 3 root files (`.gitattributes`, `DEVELOPMENT_LEDGER.md`,
   `REPOSITORY_AUDIT.md`). The previous audit's counts are confirmed exactly.
4. **The source ZIP is not reproducible across checkouts.** Entry timestamps come
   from file modification times, so two clones of the same commit produce
   different archives. Rebuilding twice in the same checkout gave the same SHA-256
   (`eb76236e…1f29`), which only shows the mtimes did not change.
5. The archive has no inventory, checksum file, or record of the source commit.

### 3.2 Line endings

`.gitattributes` contains a single rule, `*.cmd text eol=crlf`. On a Windows
checkout with `core.autocrlf=true`, `frontend/index.html` is checked out with CRLF,
and the previous audit measured a 718,041-byte bundle from CRLF input against
718,026 bytes from LF. Linux checkouts are LF, so this could not be reproduced
here; the mechanism (Vite copies `index.html` whitespace into the bundle) is
visible in the build configuration.

## 4. Documentation

`python scripts/check_doc_links.py` (added on this branch; it checks every
relative link and image in tracked Markdown against the Git index) reports
**1 broken relative link**: `docs/HYDRA_LIVE_REAL_APPS.md` line 5 →
`hydra-live-evidence/v0.5-real/`. The directory does not exist in the 184 commits
of `main` history fetched, and no commit has ever added it. CI uploads a
`real-llm-compatibility` artifact from the Gradio-only `real-llm` job, but those
artifacts are later runs, not the Open WebUI + Gradio evidence the document
describes.

Missing governance files: no `LICENSE`, `CONTRIBUTING.md`, `SECURITY.md`,
`CHANGELOG.md`, pull request template or issue templates.

## 5. Dependencies

| Declaration | Content |
| --- | --- |
| `pyproject.toml` | No required dependencies; extras `scan`, `redteam`, `models`, `images`, `dashboard`, `browser`, `all` |
| `[all]` | `scan, redteam, models, images` — excludes `dashboard` and `browser` |
| `environment.yml` | Python 3.11, `-e .[scan,redteam,images]` |
| `environment-models.yml` | Python 3.11, `-e .[all]` |
| `frontend/package.json` | Exact pins; Node not declared (`engines` absent) |
| `browser-extension/package.json` | Mixed: exact pins plus `^` ranges for `@types/chrome` and `@playwright/test`; Node not declared |
| CI | Node 22 for both projects; Python 3.11–3.14 |

Test-only Python dependencies (`httpx`, `jsonschema`) and lint tools (`ruff`,
`mypy`) are not declared anywhere except CI commands.
