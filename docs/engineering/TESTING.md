# Testing

Every command here runs from the repository root. Nothing in the offline suite contacts a model,
the network or an external system; the integration tests use the built-in deterministic mock target
on loopback.

## Python suites

| Suite | Install | Command | Notes |
| --- | --- | --- | --- |
| Offline (default) | `pip install -e ".[test]"` | `python scripts/run_tests.py` | What CI runs on 3.10–3.14 (Linux) and 3.10, 3.11, 3.14 (Windows) |
| Offline, no extras | `pip install -e .` | `python scripts/run_tests.py` | Checks the core package alone; every dashboard, browser and framework test skips as a dependency skip |
| Integration | `pip install -e ".[scan,redteam,images,dashboard]" httpx` (CPU PyTorch first) | `BADTOKEN_TEST_INTEGRATIONS=1 python scripts/run_tests.py` | Real Garak and PyRIT against the mock target; CI fails the job if any test skips as an integration test |
| One test module | any, or none | `python scripts/run_tests.py -k test_portability` | `-k` matches part of a test id. Without an installed badtoken the runner imports this checkout |

`python -m unittest discover -s tests -v` still works; `scripts/run_tests.py` runs the same discovery
and adds:

- counts of passed, failed, errored, skipped, expected-failure and unexpected-success tests;
- skips grouped by cause: **dependency** (optional package missing), **integration** (opt-in with
  `BADTOKEN_TEST_INTEGRATIONS=1`), **browser** (no Chrome/Edge/Chromium binary), **platform** (test only
  applies to another OS), **environment** (a local resource such as a free port was not available),
  **other**;
- `--json PATH` for a machine-readable record, and a Markdown table in the GitHub job summary;
- `--max-skips CATEGORY=N`, which fails the run if a category grows. CI sets `dependency=5`,
  `platform=1` and `other=0` with the test extra installed, so a dependency that silently stops
  installing, or a new platform skip, fails the job instead of hiding in the skip count. The
  integration jobs set `integration=0`, `dependency=2` (the jsonschema tests), `platform=1` and
  `other=0`.

With the test extra installed, the expected skips are at most 5 dependency skips (Garak and PyRIT,
which need the heavy `scan`/`redteam` extras), every integration test (opt-in), browser skips when no
Chrome or Edge is installed, and 1 platform skip (on Linux the Windows-only standard-input test; on
Windows the SIGTERM test). The runner prints the count for each category and, with `--json`, every
reason, so the current numbers are always in its output rather than here.

## Browser-based tests

`tests/test_report_ui.py` renders reports in headless Chrome or Edge (set `BADTOKEN_BROWSER` to a
binary to choose one). Each render uses a fresh profile directory that is always removed, runs in its
own process group, is killed with its children on timeout, and reports one of four sanitized failures:
*browser could not start*, *browser timed out*, *browser failed* (non-zero exit) or *browser produced no
document*. Without a browser these tests skip with a **browser** category reason.

The extension's Playwright tests (`npm run test:browser` in `browser-extension/`) run in the
"Browser extension" workflow on pushes to `main` and on pull requests into `main` and `engineering/**`
branches.

## Frontend and extension

```sh
(cd frontend && npm ci && npm run test:research && npm run build)
(cd browser-extension && npm ci && npm test && npm run build)
node --test javascript-chat-check/runner.test.cjs   # no dependencies; CI runs it in the frontend job
```

`npm ci` fails when `package-lock.json` does not match `package.json`, which is the lockfile
consistency check CI relies on.

## Generated assets

`npm run build` in `frontend/` writes `badtoken/assets/hydra/index.html`, which is committed so the
Python package can render reports without Node. After building, run:

```sh
python scripts/check_generated_assets.py
```

It compares the built file with the blob committed at `HEAD` (not the working tree, so an edited
checkout cannot pass by accident), prints both SHA-256 digests and the first differing byte, counts
CRLF line endings, and fails if the bundle contains an absolute build path. CI runs it on Linux and on
Windows with `core.autocrlf=true`.

If it fails only on Windows, the usual cause is line-ending conversion of a build input. The
dashboard's HTML template is pinned to LF in `.gitattributes` because Vite copies its line endings into
the bundle (a CRLF checkout produced a bundle 15 bytes larger). If a new input starts to differ, pin it
the same way rather than renormalizing the bundle.

## Packaging and release tests

`tests/test_package_data.py` fails if a non-Python file under `badtoken/` is not declared as package
data (this is how the missing ATLAS taxonomy was found). `tests/test_release_packaging.py` builds
release archives from temporary Git repositories and from `HEAD`; see [RELEASING.md](RELEASING.md).
The CI `package` job builds the wheel twice and requires identical bytes, runs `twine check --strict`,
installs the wheel into a clean environment and loads its data, and verifies release checksums.

## Lint, types and documentation

```sh
pip install -e ".[dev]"
ruff check badtoken tests scripts badtoken.py
mypy badtoken
python scripts/check_doc_links.py      # relative links in tracked Markdown resolve to tracked files
```

## What CI does not cover

- macOS is not tested.
- Real models, real chat sites and hosted APIs are never contacted by CI (the `real-llm` extension job
  uses a small local Ollama model on the runner, on pull requests only).
- Windows runs the offline suite with the test extra; Garak/PyRIT integration tests run on Linux only.
