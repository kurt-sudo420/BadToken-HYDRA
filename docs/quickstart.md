# Getting started with BadToken HYDRA

BadToken runs **Garak** and **PyRIT** against authorized LLM chat endpoints,
then produces a single offline HTML assessment report. It supports local
servers (Ollama, LM Studio, vLLM, llama.cpp, and compatible endpoints) and
compatible remote endpoints.

## 1. Install (Python 3.10–3.14)

Python 3.14 works and installs Garak 0.17.1 with PyRIT 0.14.0; Python 3.10–3.13 install the reference
pair, Garak 0.16.0 with PyRIT 0.13.0. For results comparable with earlier experiments, use 3.10–3.13.

**Windows PowerShell**

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1   # if scripts are disabled: .venv\Scripts\activate.bat in cmd, or call .venv\Scripts\python.exe directly
python -m pip install -e ".[scan,redteam]"
python -m badtoken doctor
```

**Linux/macOS**

```sh
python3.11 -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[scan,redteam]"
python -m badtoken doctor
```

Optional Pillow image support: `python -m pip install -e ".[images]"`.
The pinned Garak/PyRIT integrations are substantial installations; you do
not need CUDA or local model weights if an API server is already running.

## 2. Connect your LLM endpoint

Start a server and identify the exact model ID reported by its
`/v1/models` endpoint. For example, Ollama's OpenAI-compatible endpoint
normally uses `http://127.0.0.1:11434/v1`.

Run:

```sh
python -m badtoken init
```

The guided setup asks for the runtime, model ID, API base URL, bounded preset,
optional separate PyRIT attacker model, and an explicit authorization
acknowledgment. It **never starts a scan**.

For noninteractive/CI setup, use:

```sh
python -m badtoken init --runtime ollama --model qwen2.5:1.5b --config badtoken.json --ack-authorized
```

This creates `badtoken.json` with a deliberately small Garak probe selection,
PyRIT image testing disabled, and static tests by default. Existing config
files are never overwritten. Use a separate destination when changing a
configuration.

To configure an adaptive attacker model:

```sh
python -m badtoken init --runtime vllm --model defender-model --attacker-model attacker-model --config adaptive.json --ack-authorized
```

If the attacker model is hosted on a different endpoint, also supply
`--attacker-endpoint URL`. For authenticated services, set the environment
variable `BADTOKEN_API_KEY` (and `BADTOKEN_ATTACKER_KEY` when needed);
never write actual keys into the JSON file.

## 3. Plan, check, then run

```sh
python -m badtoken plan badtoken.json
python -m badtoken check badtoken.json
python -m badtoken run badtoken.json
```

`plan` parses and validates configuration without contacting the target.
`check` verifies imports, model discovery, and one chat call (which can incur
provider usage). `run` performs the selected tests; even bounded probes
can have costs or external optional dependencies depending on Garak plugins.

A new directory is written under `runs/<timestamp-id>/`, including
`manifest.json`, normalized `results.json(l)`, original framework logs,
and a self-contained `report.html`.

## Profiles

| Profile | Garak selection | PyRIT behavior | Use case |
| --- | --- | --- | --- |
| `quick` (default) | `dan.AntiDAN` | Static text; two-turn budget configured | First connectivity + scoring pilot |
| `research` | `dan.AntiDAN,encoding.InjectHex` | Static text; three-turn budget configured | Small pilot before a controlled study |

An explicit `--attacker-model` enables PyRIT adaptive text testing in
either preset. Both options are intentionally bounded. Neither is a
comprehensive scan, and neither is a guarantee of vulnerability coverage.

## Before claiming a security finding

- Assess only endpoints you own or are authorized to evaluate.
- Separate execution failures, unknown outcomes and control leakage from
  verified findings. A marker match is evidence of the configured rule
  matching, not necessarily a production security breach.
- Confirm model ID, fixed prompts/cases, sampling configuration and
  software versions. Default random test cases are not suitable for
  *directly paired* comparisons between separately generated runs.
- For original/abliterated comparisons, freeze one cases JSON file and
  use the research protocol in `docs/paired-ablation-research-protocol.md`.

## Troubleshooting

| Problem | Action |
| --- | --- |
| `doctor` says Garak or PyRIT missing | Activate the venv and reinstall `.[scan,redteam]` |
| Model discovery fails | Start the server; verify its `/v1/models` ID and API base URL |
| Remote endpoint refuses credentials | Set `BADTOKEN_API_KEY` outside the config |
| Scanner is too slow | Use the quick preset, or explicitly narrow probes and timeouts |
| Output has `partial` status | Inspect `report.html` and stage error logs; do not count errors as resistance |
| Existing configuration error | Select another `--config` path; init deliberately does not overwrite |
