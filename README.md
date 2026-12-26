# BadToken

A Python library and single-entry-point CLI that unifies **NVIDIA Garak** (vulnerability probes) and **Microsoft PyRIT** (single- and multi-turn attacks) against one verified target, with optional model preparation, normalized results, and a single offline HTML dashboard for each run. Run either framework alone or both in sequence; a failure in one never silently prevents the other.

Each run produces a **BadToken HYDRA** assessment report: one self-contained HTML file (no server, no network) with an executive overview, a unified attack-results table, separate Garak and PyRIT sections, per-finding evidence views, multi-turn conversation transcripts, execution history, and provenance.

## Project status

| | |
| --- | --- |
| Package | `badtoken` 0.2.0 (Python), HYDRA dashboard 2.0.0, HYDRA Live extension 0.6.0 |
| Python | 3.10–3.14, tested in CI on Linux and Windows ([compatibility](docs/engineering/COMPATIBILITY.md)) |
| Releases | Built from one Git revision by `scripts/build_release.py` ([releasing](docs/engineering/RELEASING.md)) |
| Health | Current measured state: [repository health](docs/engineering/REPOSITORY_HEALTH.md) |
| License | Not yet chosen by the owner; see [Contributing, security and license](#contributing-security-and-license) |

## Features

- Garak and PyRIT against the same verified OpenAI-compatible endpoint, each isolated so one failing does not stop the other.
- One normalized result schema (`results.jsonl`) that never averages Garak and PyRIT metrics together.
- Finding-driven follow-up: Garak findings are ranked and followed up with bounded PyRIT objectives.
- A self-contained offline HTML dashboard per run, plus a local dashboard server with live scan monitoring.
- HYDRA Live, a browser extension that assesses an authorized chat web page through its own UI.
- Optional model preparation (abliteration) and paired original-versus-prepared comparisons for research.

## Authorized use

Use only endpoints and pages you own or are explicitly authorized to evaluate. Scans send adversarial
prompts and can be long-running; budgets bound PyRIT requests, and Garak's volume is set by its probe
selection and time budget. Results describe narrow, observable behaviors (for example, whether an exact
synthetic marker appeared); they are not a general harm score or proof of real-world exploitation.

## Requirements

- Python 3.10–3.14. The core package uses only the standard library; scanning extras are large.
- For the dashboard and extension builds: Node.js 22 (CI) with npm.
- For HYDRA Live and browser rendering tests: Chrome or Edge 116+.
- An OpenAI-compatible model endpoint for real scans (Ollama, LM Studio, vLLM, llama.cpp, TGI or a hosted API).

## Installation

Use Python 3.10–3.14. Run these commands from this directory.

Python 3.14 installs a newer framework pair (Garak 0.17.1 and PyRIT 0.14.0), because PyRIT 0.13.0 does not
support 3.14 and Garak 0.16.0 cannot share an environment with any PyRIT release that does. Python 3.10–3.13
keep the reference pair (Garak 0.16.0 and PyRIT 0.13.0) that the existing experiments and research numbers
were produced with. Both pairs pass the same test suite, but the framework versions differ, so use Python
3.10–3.13 when you need results comparable with earlier runs. Every manifest records the versions it used,
and `badtoken resume` refuses to continue a run under different versions.

```sh
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1   (if scripts are disabled, use cmd: .venv\Scripts\activate.bat,
#   or skip activation and run .venv\Scripts\python.exe in place of python below)
# Linux/macOS: source .venv/bin/activate
python -m pip install -e ".[scan,redteam,images]"
python -m badtoken doctor
```

For local Hugging Face model loading and weight preparation:

```sh
python -m pip install -e ".[all]"
```

Install the appropriate PyTorch build for your GPU/driver when using CUDA. The minimal library, configuration checks, and report import use only the Python standard library. Scanner/model extras are substantial optional dependencies.

### Conda

```sh
conda env create -f environment.yml
conda activate badtoken
python -m badtoken doctor
```

Use `environment-models.yml` for local weight preparation. Commands use the active Python interpreter, so venv and Conda work the same way. Conda installation itself is not required by BadToken.

Optional dependency groups (`scan`, `redteam`, `models`, `images`, `dashboard`, `browser`, `all`, `test`, `dev`)
are described in [COMPATIBILITY.md](docs/engineering/COMPATIBILITY.md#optional-dependency-groups).

## One-command scan

If you already have an OpenAI-compatible model endpoint (Ollama, LM Studio,
vLLM, llama.cpp or another supported server), one command runs the whole
pipeline — preflight, Garak, PyRIT, verification and the report — with no
config file:

```sh
python -m pip install -e ".[scan,redteam]"
python -m badtoken scan --model qwen2.5:1.5b --endpoint http://127.0.0.1:11434/v1
```

`scan` builds a bounded configuration from a **profile**, runs preflight
(dependency, version and live-endpoint checks), shows you exactly what it will
do and its request and time budgets, and then runs the pipeline. Add
`--open` to open the dashboard when it finishes.

| Profile | Garak | PyRIT | Adaptive | For |
| --- | --- | --- | --- | --- |
| `quick` | focused injection set | 2 turns, 60 req | off | a smoke test or first look |
| `standard` (default) | every family with a follow-up | 3 turns, 150 req | on, with `--attacker-model` | a balanced assessment |
| `deep` | all installed probes | 5 turns, 600 req | on, with `--attacker-model` | an overnight or cluster run |

```sh
python -m badtoken scan --model MODEL --endpoint URL --profile quick      # fast
python -m badtoken scan --model MODEL --endpoint URL --dry-run            # preflight only
python -m badtoken scan --model MODEL --endpoint URL \
    --attacker-model MODEL2 --profile standard                           # enable adaptive follow-up
python -m badtoken scan --list-profiles                                   # describe the profiles
```

Adaptive follow-up needs a separate attacker model (`--attacker-model`); without
one the target would attack itself, which is weak evidence, so the profiles
leave it off and say so in the plan. `request_budget` is a hard cap on PyRIT's
outbound requests; Garak's volume is set by its probe selection and time budget.
Set `BADTOKEN_API_KEY` if your endpoint needs a key.

### Full control with a config file

For repeatable experiments, pin every field in a config file instead:

```sh
python -m badtoken init
python -m badtoken check badtoken.json
python -m badtoken run badtoken.json
```

`init` walks you through authorized endpoint setup, generates a small bounded
starter run, and does **not** contact your model or execute attacks. It never
overwrites an existing config. `check` validates your live endpoint and
dependencies before `run` starts the scan.

For noninteractive setup:

```sh
python -m badtoken init --runtime ollama --model qwen2.5:1.5b --ack-authorized
```

### What you'll see

`check` prints a readable checklist on stderr, with a fix-it hint for each
problem: server not running, model ID mismatch, missing key, missing framework,
or blocked import. `run` shows progress while it works:

```text
badtoken: garak running 12m 40s (budget 48h 00m 00s) | probes.dan.AntiDAN: 60%|######    | 3/5
badtoken: pyrit [3/11] direct_override / adaptive -> MARKER EMITTED, 2 turn(s), 4.1s
```

It finishes with a summary: per-framework verdicts, problems with hints, the
top findings, the report path, and what to review next. stdout stays pure JSON
(now with a `hints` field), so scripts and CI are unaffected. Add `--open` to
open the report when the run ends. Set `orchestration.progress_interval` (in
seconds, default 30, 0 = off) to change the Garak heartbeat.

See [the full Windows/Linux quickstart](docs/quickstart.md) for virtual
environments, API keys, other providers, common errors, and research safeguards.

## What a run produces

Each run writes `runs/<timestamp-id>/` with `report.html` (the HYDRA dashboard), `manifest.json`,
normalized `results.json`/`results.jsonl`/`results.csv`, `summary.md`, `badtoken.log`, and every native
Garak and PyRIT artifact. Exit codes, configuration keys and the result schema are in the
[user guide](docs/USER_GUIDE.md#unified-usage).

## Dashboard

`report.html` is the interactive HYDRA dashboard with findings, investigation chains, transcripts and
research chart exports; `--open` opens it when a run ends. `hydra.html` remains a compatible alias and the
older format is saved as `legacy-report.html`. `badtoken dashboard <runs>` serves the dashboard locally with
live scan monitoring and the scan builder. See [docs/HYDRA_DASHBOARD.md](docs/HYDRA_DASHBOARD.md) and
[docs/COORDINATED_SCANS.md](docs/COORDINATED_SCANS.md).

## Browser extension (HYDRA Live)

HYDRA Live connects an explicitly authorized chatbot web page to the local HYDRA backend and assesses it
through the page's own UI. Install, build and load instructions: [docs/HYDRA_LIVE.md](docs/HYDRA_LIVE.md).
Step-by-step live demo, with the bundled demo chatbot: [docs/HYDRA_LIVE_DEMO.md](docs/HYDRA_LIVE_DEMO.md).

## Research workflows

Paired comparisons of an original and an abliterated checkpoint, Garak scan comparisons, campaigns and the
adaptive engine benchmark are described in the [user guide](docs/USER_GUIDE.md#research-comparison-original-vs-abliterated-checkpoint),
[paired comparison and research validity](docs/paired-comparison-usage.md) and
[docs/RESEARCH_READINESS.md](docs/RESEARCH_READINESS.md). Committed research evidence is historical and is
never regenerated by tooling.

## Documentation

| Topic | Document |
| --- | --- |
| First run on Windows or Linux | [docs/quickstart.md](docs/quickstart.md) |
| Full usage reference | [docs/USER_GUIDE.md](docs/USER_GUIDE.md) |
| Garak → PyRIT follow-up manual | [docs/AUTOMATED_GARAK_PYRIT_GUIDE.md](docs/AUTOMATED_GARAK_PYRIT_GUIDE.md) |
| Adaptive Engine 3.0 | [docs/ADAPTIVE_ENGINE_3.md](docs/ADAPTIVE_ENGINE_3.md) |
| Dashboard | [docs/HYDRA_DASHBOARD.md](docs/HYDRA_DASHBOARD.md) |
| HYDRA Live | [docs/HYDRA_LIVE.md](docs/HYDRA_LIVE.md) |
| HYDRA Live demo launch guide | [docs/HYDRA_LIVE_DEMO.md](docs/HYDRA_LIVE_DEMO.md) |
| Architecture | [docs/engineering/ARCHITECTURE.md](docs/engineering/ARCHITECTURE.md) |
| Development setup | [docs/engineering/DEVELOPMENT.md](docs/engineering/DEVELOPMENT.md) |
| Testing | [docs/engineering/TESTING.md](docs/engineering/TESTING.md) |
| Compatibility | [docs/engineering/COMPATIBILITY.md](docs/engineering/COMPATIBILITY.md) |
| Releasing | [docs/engineering/RELEASING.md](docs/engineering/RELEASING.md) |
| Troubleshooting | [docs/engineering/TROUBLESHOOTING.md](docs/engineering/TROUBLESHOOTING.md) |
| Repository health | [docs/engineering/REPOSITORY_HEALTH.md](docs/engineering/REPOSITORY_HEALTH.md) |
| Historical validation rounds | [VALIDATION.md](VALIDATION.md) |

## Testing

```sh
python -m pip install -e ".[test]"
python scripts/run_tests.py          # offline suite, with outcomes and skips counted by cause
```

Integration tests with real Garak and PyRIT, lint, type checks and the frontend and extension suites are
described in [TESTING.md](docs/engineering/TESTING.md).

## Development

```sh
python -m pip install -e ".[dev]"
ruff check badtoken tests scripts badtoken.py
mypy badtoken
(cd frontend && npm ci && npm run build)   # regenerates the committed dashboard bundle
```

See [DEVELOPMENT.md](docs/engineering/DEVELOPMENT.md) for the full workflow.

## Compatibility

Python 3.10–3.13 install the reference framework pair (Garak 0.16.0, PyRIT 0.13.0); Python 3.14 installs
Garak 0.17.1 with PyRIT 0.14.0. Linux and Windows are tested in CI; macOS is not. Details and the full
matrix: [COMPATIBILITY.md](docs/engineering/COMPATIBILITY.md).

## Troubleshooting

`python -m badtoken doctor` and `python -m badtoken check <config>` report missing or blocked dependencies
and endpoint problems with a fix-it hint for each. Common problems, including Windows Smart App Control
blocking native DLLs, are in [TROUBLESHOOTING.md](docs/engineering/TROUBLESHOOTING.md).

## Contributing, security and license

- Contributions: [CONTRIBUTING.md](CONTRIBUTING.md). Changes are recorded in [CHANGELOG.md](CHANGELOG.md).
- Reporting a vulnerability in BadToken itself: [SECURITY.md](SECURITY.md).
- License: the repository does not yet contain a license file, so no license is granted. Choosing one is
  the owner's decision; until then, ask the owner before reusing the code.

Flipper Zero/NFC/wireless functionality is excluded per the agreed LLM-first scope.
