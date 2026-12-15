# Development

## Set up

```sh
python -m venv .venv
source .venv/bin/activate            # Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"    # package + test dependencies + ruff, mypy, build, twine
python scripts/run_tests.py
```

Add `scan,redteam` (and CPU PyTorch first, `pip install torch --index-url
https://download.pytorch.org/whl/cpu`) to run the Garak/PyRIT integration tests. For the dashboard
and extension, install Node.js 22 and run `npm ci` in `frontend/` and `browser-extension/`.

On Windows, if PowerShell refuses to load `npm.ps1`, call `npm.cmd` instead; do not change the
execution policy.

## Everyday loop

| Change | Run before pushing |
| --- | --- |
| Python under `badtoken/` | `python scripts/run_tests.py`, `ruff check badtoken tests scripts badtoken.py`, `mypy badtoken` |
| Dashboard under `frontend/` | `npm run test:research && npm run build` in `frontend/`, then `python scripts/check_generated_assets.py` after committing the rebuilt bundle |
| Extension under `browser-extension/` | `npm test && npm run build` in `browser-extension/` |
| Packaging, `pyproject.toml`, release manifest | `python scripts/run_tests.py -k release -k package_data` |
| Markdown | `python scripts/check_doc_links.py` |

## Conventions

- **Keep the core dependency-free.** `badtoken` imports only the standard library at import time;
  optional integrations import inside the functions that need them.
- **Never execute evidence.** Model output, prompts and imported reports are data. Render with
  `textContent`, embed as escaped JSON, and never pass them to a shell.
- **Subprocesses** go through `badtoken.process` (no shell, own process group, tree kill on timeout).
- **Do not pool metrics** across frameworks; see [ARCHITECTURE.md](ARCHITECTURE.md).
- **Historical evidence is read-only.** Files under `research/`, `reports/`, `docs/hydra-live-evidence/`
  and the dated rounds in `VALIDATION.md` record what was measured at the time. Add new records
  instead of editing old ones.
- **Generated bundle.** Commit `badtoken/assets/hydra/index.html` together with the frontend change
  that produced it, built from a clean `npm ci`.
- **Line endings.** `.gitattributes` pins `.cmd` files to CRLF and the dashboard template and bundle
  to LF. Four source files are stored with CRLF today (`badtoken/hydra/pdf.py` and three files under
  `frontend/src/views/`); they are left as they are until the dashboard redesign lands, to avoid
  conflicts.
- **Tests first for behavior changes.** For refactors of large modules, add characterization tests that
  pin the current public behavior before moving code.

## Commits and pull requests

Keep commits focused and reviewable, one logical change each, with a message that says what changed
and why. Pull requests use the template in `.github/pull_request_template.md`. See
[CONTRIBUTING.md](../../CONTRIBUTING.md).

## Local-only files

Keep machine-specific files out of Git: virtual environments, `runs/`, `models/`, browser profiles,
`.env` files, keys, and generated campaign configs are ignored.
