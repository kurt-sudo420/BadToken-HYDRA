# Compatibility

Status words in this document mean: **tested in CI** (a workflow runs it on every pull request),
**tested manually** (a dated record exists, linked), **expected to work** (no test; no known reason it
would fail), **not supported**.

## Python and operating systems

| Python | Linux | Windows | macOS | Framework pair installed by `scan`/`redteam` |
| --- | --- | --- | --- | --- |
| 3.10 | Tested in CI (offline, test extra and no extras) | Tested in CI (offline, test extra) | Expected to work | Garak 0.16.0 + PyRIT 0.13.0 |
| 3.11 | Tested in CI (offline; integration; extension backend) | Tested in CI (offline, test extra) | Expected to work | Garak 0.16.0 + PyRIT 0.13.0 |
| 3.12 | Tested in CI (offline) | Expected to work | Expected to work | Garak 0.16.0 + PyRIT 0.13.0 |
| 3.13 | Tested in CI (offline) | Expected to work | Expected to work | Garak 0.16.0 + PyRIT 0.13.0 |
| 3.14 | Tested in CI (offline, test and no extras; integration) | Tested in CI (offline, test extra) | Expected to work | Garak 0.17.1 + PyRIT 0.14.0 |
| ≤ 3.9, ≥ 3.15 | Not supported (`requires-python = ">=3.10,<3.15"`) | | | |

Why two framework pairs: PyRIT 0.13.0 does not install on Python 3.14, and Garak 0.16.0 conflicts with
every PyRIT release that does (`datasets<4` against `>=4.8`). Python 3.10–3.13 keep the reference pair
that the existing experiments were run with; use them when results must be comparable with earlier runs.
The pins live in `pyproject.toml` and `badtoken/checks.py` (`PINNED`, `PINNED_PY314`) and must change
together. Every run manifest records the versions it used, and `badtoken resume` refuses to continue a run
under different versions.

Windows-specific behavior covered in CI: paths with spaces and non-ASCII characters, UTF-8 file writes,
child processes reading standard input, process-tree cleanup on timeout, the `doctor` report, the
Windows-only standard-input isolation of the HYDRA Live native host, and a byte-for-byte dashboard
rebuild with `core.autocrlf=true`. Garak/PyRIT integration tests and the Playwright extension tests run on
Linux only.

## Optional dependency groups

| Extra | Installs | Needed for |
| --- | --- | --- |
| *(none)* | nothing | Configuration checks, report import and rendering, the CLI's offline commands |
| `scan` | Garak (pinned per Python, above) | Garak stage |
| `redteam` | PyRIT (pinned per Python), `openai`, `scipy` | PyRIT stage, adaptive follow-up |
| `models` | `torch`, `transformers`, `accelerate`, `safetensors` | Local weights, abliteration, the built-in Transformers server |
| `images` | `Pillow` | Rendering text into image test cases |
| `dashboard` | `fastapi`, `uvicorn` | `badtoken dashboard` (local server, live monitoring, scan builder) |
| `browser` | `fastapi`, `uvicorn[standard]` | HYDRA Live backend |
| `all` | `scan`, `redteam`, `models`, `images` | Every scanning and model integration. It does **not** include `dashboard`, `browser`, `test` or `dev`; that has always been its meaning and is kept so existing installs do not change. |
| `test` | `dashboard`, `browser`, `httpx`, `jsonschema` | The offline test suite with no dependency skips except Garak/PyRIT |
| `dev` | `test`, `ruff`, `mypy`, `build`, `twine` | Contributor tooling |

Common combinations:

```sh
pip install -e ".[scan,redteam,images]"            # scanning
pip install -e ".[scan,redteam,dashboard]"         # scanning + local dashboard
pip install -e ".[browser,scan,redteam]"           # HYDRA Live
pip install -e ".[all,dashboard]"                  # everything a user runs
pip install -e ".[dev]"                            # development
```

Install CPU PyTorch from the PyTorch index first if you do not need CUDA; otherwise install the build that
matches your GPU driver. vLLM is a separate deployment dependency and is best kept in its own environment.

## Node.js and browsers

| Component | Node.js | Lockfile | Runtime |
| --- | --- | --- | --- |
| `frontend/` (dashboard build) | 22 in CI | `frontend/package-lock.json` | The built bundle runs in any current Chromium, Firefox or Safari; it is a static file |
| `browser-extension/` | 22 in CI | `browser-extension/package-lock.json` | Chrome or Edge 116+ (Manifest V3 side panel) |

Use Node.js 22.18 or later in the 22.x line to match the CI toolchain and run the extension tests.
The package manifests describe the build dependencies. Both builds accept 20.x and 22 or later.
The dashboard also accepts Node 18 above 18.0.0. Vite excludes Node 21.

## Model endpoints

Any server with OpenAI-compatible `/models` and `/chat/completions` routes and system-message support:
Ollama, LM Studio, vLLM, llama.cpp `llama-server`, TGI and hosted APIs. These are protocol adapters,
not bundled servers. CI only ever uses the built-in deterministic mock target (and, in the extension
workflow, a small local Ollama model on the runner).

## Versioning

The repository ships three independently versioned things:

| Thing | Version source | Current |
| --- | --- | --- |
| Python package `badtoken` | `pyproject.toml` `version` and `badtoken/__init__.py` `__version__` (must match; the release builder checks) | 0.2.0 |
| HYDRA dashboard bundle | `frontend/package.json` `version` | 2.0.0 |
| HYDRA Live extension | `browser-extension/package.json` and its `manifest.json` (must match; the release builder checks) | 0.6.0 |

Recommended policy (not yet adopted by the owner; no version was changed in this work):

- Use semantic versioning for each thing separately. While `badtoken` is below 1.0, a minor bump
  (0.2 → 0.3) may change behavior; say so in [CHANGELOG.md](../../CHANGELOG.md).
- Bump the Python package when the CLI, configuration schema, result schema or Python API changes; bump
  the dashboard when the bundle changes; bump the extension when anything under `browser-extension/`
  that ships in `dist/` changes.
- Tag releases as `v<python version>` and list the dashboard and extension versions in the release notes
  and in `RELEASE_INFO.json` (the release builder writes all three).
- Change result or evidence schemas only with a new schema version, because committed research evidence
  must stay readable.
