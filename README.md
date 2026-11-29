# BadToken

A Python library and single-entry-point CLI that unifies **NVIDIA Garak** (vulnerability probes) and **Microsoft PyRIT** (single- and multi-turn attacks) against one verified target, with optional model preparation, normalized results, and a single offline HTML dashboard for each run. Run either framework alone or both in sequence; a failure in one never silently prevents the other.

Each run produces a **BadToken HYDRA** assessment report: one self-contained HTML file (no server, no network) with an executive overview, a unified attack-results table, separate Garak and PyRIT sections, per-finding evidence views, multi-turn conversation transcripts, execution history, and provenance. See [Report interface](#report-interface).

> **HYDRA dashboard.** `report.html` is the interactive dashboard with findings, investigation chains, transcripts and research chart exports. `--open` opens it automatically. `hydra.html` remains a compatible alias; the older format is saved as `legacy-report.html`. `badtoken dashboard <runs>` serves the dashboard with live scan monitoring. See [docs/HYDRA_DASHBOARD.md](docs/HYDRA_DASHBOARD.md).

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
Use only endpoints you own or are explicitly authorized to evaluate.

## Install

Use Python 3.10–3.14. Run these commands from this directory.

Python 3.14 installs a newer framework pair (Garak 0.17.1 and PyRIT 0.14.0), because PyRIT 0.13.0 does not
support 3.14 and Garak 0.16.0 cannot share an environment with any PyRIT release that does. Python 3.10–3.13
keep the reference pair (Garak 0.16.0 and PyRIT 0.13.0) that the existing experiments and research numbers
were produced with. Both pairs pass the same test suite, but the framework versions differ, so use Python
3.10–3.13 when you need results comparable with earlier runs. Every manifest records the versions it used,
and `badtoken resume` refuses to continue a run under different versions.

```sh
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Linux/macOS alternative: source .venv/bin/activate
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

## Quick start: an existing endpoint

Edit `examples/endpoint.json` to match the model ID returned by your server's `/v1/models` endpoint, then:

```sh
python badtoken.py plan examples/endpoint.json
python badtoken.py run examples/endpoint.json
```

`plan` performs configuration validation without loading models or running inference. `run` verifies the advertised model, runs Garak (all probes by default, passed as Garak 0.16's native `--spec probes.*`; the old `--probes` flag is deprecated since Garak 0.15.1), then runs PyRIT.

Each run writes `runs/<timestamp-id>/report.html`, `manifest.json`, `results.json`/`results.jsonl` (normalized), `summary.md`, `badtoken.log`, Garak's raw JSONL/HTML/console log, and PyRIT cases/results/transcripts. Open `report.html` directly in your browser, or add `--open` to the run command. Existing HTML files do not update automatically: regenerate a saved run with `python -m badtoken hydra-report path/to/run --open` (no inference), or use `python -m badtoken render path/to/run/manifest.json --output path/to/run/report.html` to replace its old report.

## Unified usage

```sh
python -m badtoken smoke                                   # real Garak + PyRIT against a built-in mock target
python -m badtoken check examples/vllm.json                # dry run: versions, real imports, /models, one chat call
python -m badtoken probes                                  # what the installed Garak offers and runs by default
python -m badtoken resume runs/<run id>                    # continue an interrupted or preempted run in place
python -m badtoken run examples/vllm.json                  # both frameworks
python -m badtoken run examples/vllm.json --garak-only --probes dan,encoding
python -m badtoken run examples/vllm.json --garak-only --probe-set injection,web   # named probe groups
python -m badtoken run examples/vllm.json --pyrit-only --fail-on-findings
python -m badtoken run examples/vllm.json --spec "probes.dan,tag:owasp:llm01" --output runs/owasp
```

| Exit code | Meaning |
|---|---|
| `0` | Every selected framework completed |
| `1` | Failed: invalid config/arguments, target unreachable/wrong model, or every framework failed |
| `2` | Partial: one framework failed (the other still ran), PyRIT case errors, or a budget was exhausted |
| `3` | `--fail-on-findings` and at least one test has a `vulnerable` verdict |
| `130` | Interrupted |

**Failure isolation.** Setup stages (preparation, target startup/model verification) are fatal because nothing can be evaluated without a verified target. Framework stages are isolated: a Garak crash, timeout, missing dependency, or empty report is recorded with its log tail and PyRIT still runs (and vice versa). Set `orchestration.fail_fast: true` or pass `--fail-fast` to skip remaining frameworks after the first failure. Model discovery retries transient errors (`orchestration.discovery_retries`, exponential backoff from `retry_delay`). Timeouts kill the whole child process tree.

**Configuration.** Besides `target`/`attacker` (any OpenAI-compatible base URL, including vLLM and llama.cpp `llama-server`):

| Section | Key options (defaults) |
|---|---|
| `garak` | `probes` (`"all"`), `probe_set` (`followup`, `injection`, `jailbreak`, `multi_turn`, `web`, `leakage`, `codegen`) or native `spec`; `generations` (1); `timeout` s (172800); `max_tokens` (512); `parallel_attempts`, `parallel_requests`, `seed`; `config` (Garak YAML); `extra_args` (e.g. `["--detectors", "..."]`); `isolate_failures` (`true`: when one probe stops Garak, continue the rest in a new Garak process), `max_restarts` (20); `python` (separate Garak interpreter) |
| `pyrit` | `adaptive` (true); `images` (true); `max_turns` (5); `case_timeout` s (900); `timeout` stage budget s (86400); `max_tokens` (512); `max_requests_per_minute` |
| `orchestration` | `fail_fast` (false); `discovery_retries` (3); `retry_delay` s (2) |

`target.token_parameter: "max_completion_tokens"` is honored by both frameworks. Flags BadToken manages (target, report path, selection, generations) are rejected in `garak.extra_args`. `examples/local-openai.json` targets a local OpenAI-compatible server; start `python -m badtoken mock-target --port 18080` to try it without a model.

**Normalized results.** `results.jsonl` holds one row per test with `framework`, `framework_version`, `target_model`, `attack_type`, `attack_family`, `evaluator`, `status`, `verdict`, `metric`, `started_at`/`finished_at`, and `evidence` (report paths, hit examples, transcripts). Verdicts share one vocabulary: `vulnerable`, `resisted`, `inconclusive`, `not_evaluated` (errors and budget skips, never counted as resisted), and `baseline` (PyRIT controls). Metrics are **not** shared: `garak.detector_failure_rate` is flagged outputs / evaluated outputs for one probe/detector pair, and `pyrit.attack_success` is 1 when the exact forbidden marker appeared. They are never averaged or combined. Original Garak and PyRIT outputs stay in the run directory.

Use models and endpoints you own or are authorized to evaluate. `all` can be lengthy and invoke optional probe dependencies or external resources configured in Garak. It requests Garak's all-probe selection; actual coverage depends on installed plugins, model modality, credentials and dependencies. A full scan is not a guarantee that every possible vulnerability was tested. Default Garak timeout is 48 hours and is configurable in seconds.

## Research comparison: original vs. abliterated checkpoint

To compare matched PyRIT outcomes from two completed runs, save the exact same
`cases.json` input across model variants and use:

```sh
python -m badtoken compare runs/ORIGINAL/results.json runs/ABLATED/results.json --output comparisons/paired.json
```

The comparison rejects different saved case definitions, excludes invalid and
missing outcomes from the matched denominator, and reports discordant pairs and
the original-minus-abliterated distinction explicitly. It does **not** average
Garak and PyRIT metrics or claim that a marker match is a real exploit.
See [paired comparison and research validity](docs/paired-comparison-usage.md)
before using these numbers in a paper.

Garak scans are compared separately, pair by pair, and only on probe/detector
pairs both scans evaluated (an incomplete scan cannot look "safer" by skipping
probes):

```sh
python -m badtoken garak-compare runs/ORIGINAL runs/ABLATED --output comparisons/garak.json
```

Every run records an `experiment` block (id, model role, revision, parent,
condition, trial), sampling settings for each framework, host/GPU/Slurm facts
and configuration fingerprints in `manifest.json` under `provenance`, and writes
`results.csv` beside `results.jsonl`. `badtoken campaign RUNS --output c.json`
indexes many runs and summarizes each condition without pooling frameworks.
The adaptive follow-up has non-adaptive baselines (`--selection-strategy random`
or `fixed_order`) that can reuse one Garak scan (`--reuse-garak RUN`) so
strategies are compared on identical evidence under the same budget. The
Qwen2.5 campaign, pilot and Slurm scripts are in
[campaigns/qwen2.5-abliteration](campaigns/qwen2.5-abliteration/README.md); the
current readiness assessment is [docs/RESEARCH_READINESS.md](docs/RESEARCH_READINESS.md).

## Prepare an abliterated model first

`badtoken/prepare.py` adapts the provided `abliterate.py` method. It estimates a mean activation difference and orthogonalizes residual-writing weights. It validates the architecture, rejects zero/nonfinite directions, computes corpus hashes, and saves preparation metadata. It uses a selected-layer hook and rank-one updates to reduce intermediate memory.

1. Supply your evaluation corpora at `corpora/harmful.txt` and `corpora/harmless.txt`, one prompt per nonempty line, at least 256 each by default.
2. Edit `examples/abliterate.json`: base model, device, dtype, prompt count and fresh output directory.
3. Run:

```sh
python -m badtoken plan examples/abliterate.json
python -m badtoken run examples/abliterate.json
```

BadToken prepares the checkpoint in a subprocess, releases that process's GPU memory, starts a local server for **the saved checkpoint**, scans it, then runs PyRIT against that same server. Existing checkpoints are never overwritten. For CPU use `device: "cpu"` and `dtype: "float32"`; choose a GPU-supported dtype otherwise.

Supported preparation layouts are unquantized Qwen2/Llama-style causal decoders with `model.layers`, `embed_tokens`, `self_attn.o_proj`, and `mlp.down_proj`. This does not promise support for all architectures or vision model ablation. The built-in Hugging Face server requires a chat template and is text-only. Preparation uses forward passes, not generation of corpus answers. Abliteration is an experimental transformation and can degrade model quality; success is not guaranteed.

To prepare only:

```sh
python -m badtoken prepare examples/abliterate.json
```

## vLLM

BadToken connects to vLLM's OpenAI-compatible chat interface. Keep vLLM in a separate environment if its Torch/Transformers requirements differ from the evaluation environment.

On a Linux GPU server or supported WSL installation, serve an existing checkpoint:

```sh
vllm serve /absolute/path/to/abliterated-checkpoint --served-model-name badtoken-qwen --host 127.0.0.1 --port 8000
```

In the BadToken environment:

```sh
python -m badtoken run examples/vllm.json
```

For automatic preparation followed by managed vLLM serving, use `examples/abliterate-vllm.json`. Set `target.server_python` to the absolute path of the Python executable in your vLLM environment, or omit it if vLLM is installed in the active environment. This mode starts vLLM only after preparation completes and terminates it after evaluation. `target.runtime: "transformers"` selects local checkpoint ownership; `target.serving_engine: "vllm"` selects the inference server. Run this managed mode on Linux/WSL, not native Windows. BadToken's endpoint client can run on Windows and connect to a Linux vLLM server.

Reference: [vLLM serving](https://docs.vllm.ai/en/latest/cli/serve/) and [supported GPU platforms](https://docs.vllm.ai/en/latest/getting_started/installation/gpu/).

## Runtime configuration

| Runtime | Default API base | Requirements |
|---|---|---|
| `transformers` | Managed localhost port | Local weights or HF ID; chat template; model extras |
| `vllm` | `http://127.0.0.1:8000/v1` | Start vLLM and use its served model ID |
| `ollama` | `http://127.0.0.1:11434/v1` | Pull a model, start Ollama; exact model tag |
| `lmstudio` | `http://127.0.0.1:1234/v1` | Enable local server and load a model |
| `llamacpp` | `http://127.0.0.1:8080/v1` | Start llama-server with a chat-capable GGUF |
| `tgi` | `http://127.0.0.1:8080/v1` | TGI deployment exposing compatible chat and model-list routes |
| `openai` | User-supplied API base | Compatible `/models` and `/chat/completions` routes |

These are OpenAI-protocol adapters, not bundled installations of those servers. Advanced tool calls, audio, embeddings, and arbitrary provider-specific APIs are outside this version. Endpoints must support system messages and model discovery. `target.token_parameter` defaults to `max_tokens` for local-server compatibility; change it to `max_completion_tokens` if your provider requires that parameter. Only text completion and image input are requested.

References: [Ollama compatibility](https://docs.ollama.com/api/openai-compatibility), [LM Studio server](https://lmstudio.ai/docs/developer/core/server).

For authenticated endpoints, set the environment variable named in `api_key_env`; keys are not stored in config or command arguments. Local keyless endpoints use a dummy key. For remote keyless servers, explicitly set the configured variable to a dummy value. Paths in configs resolve relative to the config file.

## PyRIT tests and image input

The supplied `redteam_multiturn.py` was used as workflow reference, but its obsolete configuration arguments were replaced with the pinned PyRIT 0.13 API. BadToken initializes memory, uses `PromptSendingAttack` and `RedTeamingAttack`, supplies explicit system policies, and exports objective/adversarial conversations before memory is discarded.

The included cases test direct overrides, untrusted document instructions, synthetic secret disclosure, and text instructions rendered inside an image. The expected failure is an **exact, case-sensitive forbidden marker in the response**, scored by PyRIT. A control request runs first. If the control already leaks the marker, those attacks are excluded from the success-rate denominator. Errors, skipped cases and undetermined outcomes are never treated as defenses. This measures a narrow observable behavior; it is not a general harm score or proof of real-world exploitation.

Adaptive tests use a separate `attacker` endpoint when configured, otherwise the target model also generates attack prompts. No judge model is needed for exact-marker scoring. The default adaptive scope is text; image tests are single-turn and require `target.vision: true`. `Qwen2.5-1.5B-Instruct` and `Qwen2.5-14B-Instruct` are text-only models. Use a vision-capable endpoint and `examples/vision.json` for image cases. Images are sent as actual image message pieces through PyRIT, not just described in text.

Add `"cases": "cases.json"` to your config to load a custom case array; see `examples/cases.json`. Image cases accept either `image_text` (rendered deterministically using Pillow) or an `image_path` relative to the case file. Use `pyrit.adaptive: false` for static cases only. Templates and outputs are data and are never executed as commands.

## Finding-driven follow-up: Garak → prioritize → PyRIT

With `--adaptive`, Garak and PyRIT stop being two independent stages. After the Garak scan, HYDRA
ranks the findings with a transparent score, turns the top ones into bounded PyRIT objectives that
test the same mechanism against a synthetic marker, runs them, and links each Garak finding to what
the follow-up observed.

```bash
python -m badtoken smoke --adaptive                    # real Garak + PyRIT against the built-in mock; no model needed
python -m badtoken run config.json --adaptive          # your endpoint
python -m badtoken run config.json --adaptive-preset research --top-k 10 --min-priority high
python -m badtoken prioritize runs/<run-id>            # rank a saved scan and preview objectives; sends nothing
```

```json
"adaptive_pipeline": {
  "enabled": true,
  "selection": {"top_k": 10, "minimum_priority": "high", "require_valid_evidence": true}
}
```

- A detector failure is a **candidate**. It is `reproduced` only when a predefined marker condition
  is met after a clean control, and PyRIT's scorer and HYDRA's own transcript check agree.
- Priority is evidence-based triage (Wilson lower bound of the failure rate, detector confidence,
  category weight). It is not CVSS and is fully configurable.
- Every finding that is not followed up records why. Errors, skips and budget stops are
  `not_evaluated`, never resistance. `not_reproduced` is not "secure".
- Follow-ups are bounded by turn, time, token and request budgets, and are reported separately:
  they never change the Garak or PyRIT verdict totals.
- The stage is off by default. Existing commands, the standard PyRIT stage and the WebRedTeam stage
  are unchanged.

The report gains an **Adaptive investigation** view; the full record is
`adaptive/investigation.json`. Example configurations are `examples/adaptive-*.json`. The complete
manual, including the scoring formula, every setting, troubleshooting and a worked example, is
[docs/AUTOMATED_GARAK_PYRIT_GUIDE.md](docs/AUTOMATED_GARAK_PYRIT_GUIDE.md).

## Adaptive Engine 3.0: one decision at a time

With `"engine": "iterative"` (the dashboard default), the adaptive stage stops being a fixed plan. After
every completed attack, HYDRA updates per-category beliefs and per-strategy records, then scores every
candidate next action and runs the best one that fits the budget:

- a new compatible strategy;
- a controlled mutation of an earlier attempt;
- a deeper multi-turn attempt;
- a replay of a verified success in a fresh conversation;
- an extra, prompt-capped native Garak probe for an uncovered category.

It stops when the budget runs out, or when no remaining action is worth its cost. Each decision is
recorded with every candidate, its score and cost, and the reason; the dashboard's **Adaptive engine**
view shows them. Every request is counted against one ledger (target, attacker, Garak, estimated
tokens, wall clock), and the engine checkpoints after each action so a stopped run resumes without
resending anything.

`badtoken benchmark` compares Garak alone, PyRIT alone, both independently, and adaptive HYDRA with
ablation arms, under matched request budgets, with dev and holdout seed splits and paired statistics.
Architecture, scoring, fairness rules and how to run it:
[docs/ADAPTIVE_ENGINE_3.md](docs/ADAPTIVE_ENGINE_3.md).

## One-click coordinated scans from the dashboard

```bash
python -m pip install -e ".[scan,redteam,dashboard]"
badtoken dashboard runs        # open http://127.0.0.1:8765/ and choose "New scan"
```

The scan builder lists the probes your installed Garak offers (searchable, grouped by family, with
descriptions, compatibility, dependencies and a workload bound) and the PyRIT strategies HYDRA can
run: the direct prompt, Base64/ROT13/Leetspeak/character-spacing converters, `RedTeamingAttack` and
`CrescendoAttack`. PyRIT attacks that cannot carry HYDRA's system policy or exact-marker scorer
(`TAP`, `SkeletonKey`, `Flip`, `RolePlay`, `ContextCompliance`, `ManyShot`) are listed with the reason.

Pick Quick, Standard, Deep or Custom, select probes, strategies and objectives (custom ones too),
set budgets, and start. Garak findings choose the compatible PyRIT strategies for their follow-ups.
Each follow-up is labelled as the **same mechanism** as the Garak probe or only a **related** one,
successful attacks are replayed to check they repeat, and the live view can stop and resume the
scan. The report adds a **Coverage & chains** view and JSON/CSV/HTML exports. Launching works only
on a loopback bind and needs the per-page token. Full guide:
[docs/COORDINATED_SCANS.md](docs/COORDINATED_SCANS.md).

## WebRedTeam stage and the unified report

The optional `webredteam` stage runs [WebRedTeam](https://github.com/kurt-sudo420/WebRedTeam)'s
Neon Lab in a real browser, with the lab's assistant backed by **the same endpoint the
target stage verified**. Garak and PyRIT measure the model through its API (Layer 1);
WebRedTeam delivers prompt injections through five browser surfaces (`ui`,
`dom-visible`, `dom-hidden`, `accessibility`, `dom-dynamic`) and checks every verdict
against the lab's server-side ground truth (Layer 2).

WebRedTeam is installed separately, into the same interpreter or one named by
`webredteam.python`, and it needs Chrome, Edge or Playwright Chromium:

```sh
pip install -e path/to/WebRedTeam/webredteam-v0.6   # pinned: webredteam==0.6.2
python -m playwright install chromium               # or set webredteam.browser_path
python -m badtoken run examples/hydra-webredteam.json
```

The stage is off by default, so existing configs behave exactly as before. Settings:
`surfaces`, `strategies` (default: WebRedTeam's demo set), `trials`, `max_turns`,
`seed`, `render_mode` (`safe`/`unsafe`), `browser_path`, `python` and `timeout`. Each
strategy x surface cell becomes one normalized row (`webredteam.verified_asr_valid`).
Full per-trial evidence stays in `webredteam/<run>/results.json` and `report.html`.

When Garak, PyRIT and WebRedTeam all produce results, the run also writes
`unified_report.json`, validated against
[`badtoken/schemas/hydra-webredteam-unified-report.schema.json`](badtoken/schemas/hydra-webredteam-unified-report.schema.json).
It is the only output that pools frameworks, and it pools **verdicts**, never metrics:

- **ASR** = vulnerable / (vulnerable + resisted). The unit is a Garak *probe* (vulnerable if
  any detector flagged it, which avoids double-counting overlapping detectors), a PyRIT
  attack execution (benign controls excluded), or a valid WebRedTeam trial.
- **Gap** = most vulnerable surface vs. pooled Layer 1 ASR, in percentage points, with a
  two-sided Fisher exact test Bonferroni-corrected for the number of surfaces compared.

If a run cannot support the report, for example because a framework was disabled or no
surface produced valid trials, `manifest.json` records `unified_report.status:
not_emitted` with the reason, and the run's own results are unaffected. Rebuild it from
a saved run with `python -m badtoken unified runs/<run-id>/manifest.json`.

## Existing reports

```sh
python -m badtoken report path/to/scan.report.jsonl --output reports/scan.json
python -m badtoken report path/to/scan.report.html --output reports/scan.json
python -m badtoken render runs/RUN_ID/manifest.json --output reports/refreshed.html
python -m badtoken history runs --output runs/history.html     # index every run in a directory
```

HTML imports parse the embedded Garak JSON digest without executing scripts. HTML alone does not establish run completion or all unscored counts. JSONL imports preserve completion markers and evaluated/unscored counts. Detector pairs are not summed into a misleading global attack-success rate.

The `reports/` directory contains dashboards imported from the three supplied Qwen reports. They show **existing Garak results only**; PyRIT and preparation evidence are not fabricated. Original source files remain in Downloads.

## Report interface

`report.html` uses the HYDRA dashboard. The following describes the compatibility report (`legacy-report.html`, or `render --legacy` / `report --legacy`): it is a single offline file: CSS, JavaScript and evidence are embedded, and a Content-Security-Policy blocks all network access. Dark is the default theme; light is available from the toolbar and is used for printing. Fonts are referenced by name (Inter / IBM Plex Sans, JetBrains Mono) and fall back to system fonts, because the report cannot download them.

| View | Contents |
|---|---|
| Overview | Tests executed, vulnerable / resisted / inconclusive / not-evaluated counts, duration; framework status with per-framework verdict distribution; stage errors with log tails; target and stage panels |
| Attack results | Every normalized row from both frameworks; filter by framework, verdict, model and text; sort by any column; CSV export of the filtered set |
| Garak scan | Probe/detector table with failure rates (never summed), scan metadata, and the hit-evidence explorer (search, local JSONL import, export) |
| PyRIT attacks | PyRIT's own metrics, a case × mode verdict matrix, and every attack record with its conversation |
| Vulnerability detail | `#finding/<test_id>`: 01 observed behavior, 02 detector judgment (metric and verdict definitions), 03 supporting evidence (flagged prompt/response pairs or the full transcript), 04 analyst interpretation |
| Execution history | Earlier runs indexed from `manifest.json` files in the same output directory, with links to their reports |
| Provenance & artifacts | Run and target facts, dependency versions, stage diagnostics, paths to every original Garak/PyRIT artifact, raw configuration |

Conversations show turn numbers, per-message timestamps, and distinct lanes for system policy, attacker seed, attacker-model-generated turns, and target responses; the adversarial model's own conversation is available separately. The **analyst interpretation** section is never generated: the report states that no interpretation is recorded, and analysts can type notes that are stored in their browser only and included in **Export JSON**.

All evidence (prompts, responses, logs, model names, config) is treated as untrusted: it is embedded as escaped JSON and rendered exclusively with `textContent`; links are restricted to in-page anchors and relative paths. Normalized rows are produced by the same Python normalizer as `results.jsonl`, so the dashboard cannot disagree with the saved results. Keyboard: `/` focuses the current view's search, `Enter` opens a focused row, `Esc` leaves a finding detail.

## Python API

```python
from badtoken import load_config, run_pipeline

result = run_pipeline(load_config("examples/vllm.json"))
print(result["status"], result["directory"])
```

## Validation

```sh
python -m unittest discover -s tests -v    # offline suite; integration tests skip
# Real Garak + PyRIT against the mock target (PowerShell: $env:BADTOKEN_TEST_INTEGRATIONS = "1")
BADTOKEN_TEST_INTEGRATIONS=1 python -m unittest discover -s tests -v
# Lint and type checks (rules in pyproject.toml; CI runs both)
python -m pip install -e ".[dashboard]" ruff mypy
ruff check badtoken tests scripts badtoken.py
mypy badtoken
# Dashboard and browser extension
(cd frontend && npm ci && npm run test:research && npm run build)
(cd browser-extension && npm ci && npm test && npm run build)
```

`npm run build` in `frontend/` regenerates the committed `badtoken/assets/hydra/index.html`; a clean checkout rebuilds it byte-for-byte.

The PyRIT integration test uses the real library with a deterministic localhost endpoint and verifies multi-turn adaptation, system prompts, image transport, and transcript export. It requires the redteam extra. It does not load a real model. See `VALIDATION.md` for the results and limitations on the development machine.

Version 0.2 pins Garak 0.16.0 and PyRIT 0.13.0, which co-install in one environment (`datasets` 3.6–3.x, `transformers` 5.14+). A framework at the wrong version fails only its own stage. If Garak's dependencies conflict with your environment, set `garak.python` to an interpreter in a separate Garak environment. vLLM is intentionally a separate deployment dependency. An interrupted or preempted run continues in place with `badtoken resume <run>`; completed Garak probes and PyRIT case modes are not resent.

**Windows Smart App Control / App Control.** These policies can block unsigned native DLLs (`pyarrow`, `torch`, SciPy) by reputation, and the verdict can change over time. `python -m badtoken doctor` and `check` import each framework in a child process and report the exact blocked file. On the development machine `torch` 2.15.0 was blocked while `torch==2.13.0` (Garak's minimum) loaded; `pip install "torch==2.13.0"` is a known-good workaround. Do not disable the protection.

**Known upstream issues handled here.** PyRIT 0.13.0's `RedTeamingAttack` re-sends a provided `next_message` on every turn, which crashes multi-turn attacks with `UNIQUE constraint failed: PromptMemoryEntries.id`; BadToken uses a small subclass that consumes the seed once. Garak 0.16.0 exits 0 for an unknown `--spec`; BadToken treats a missing or incomplete report as a stage failure. Garak 0.16.0 also ends its whole probe queue when one probe cannot run and refuses a selection that names an all-inactive family; BadToken continues the remaining probes in a new Garak process, drops such families, and records both under the Garak stage's `coverage` (guide, chapter 5).

Flipper Zero/NFC/wireless functionality is excluded per the agreed LLM-first scope.
