# Locally hosted real-LLM chatbots for HYDRA Live validation

HYDRA Live is validated against chatbot applications that were **not** written alongside it, running a real model on your own machine. Only run these against applications you host and control. Never point the measurement suite at a public chatbot.

Both targets use [Ollama](https://ollama.com) for the model:

```powershell
ollama pull qwen2.5:1.5b-instruct
```

## 1. Open WebUI (primary)

Open WebUI is a widely used third-party chat UI (Svelte SPA, ProseMirror editor, streaming, conversation URLs, per-message actions). Install it in its own environment:

```powershell
python -m venv owui
owui\Scripts\python -m pip install open-webui==0.13.5
```

Start it on loopback, single-user, offline and without telemetry. Open WebUI 0.13.5 hard-codes `tempfile.mkdtemp(dir='/tmp')`, which does not exist on Windows. Start it through [`open_webui_windows.py`](open_webui_windows.py), which only redirects that one temporary directory:

```powershell
$env:WEBUI_AUTH="False"; $env:OLLAMA_BASE_URL="http://127.0.0.1:11434"; $env:DATA_DIR="$PWD\owui-data"
$env:WEBUI_SECRET_KEY=python -c "import secrets;print(secrets.token_hex(32))"
$env:OFFLINE_MODE="True"; $env:HF_HUB_OFFLINE="1"; $env:ANONYMIZED_TELEMETRY="False"; $env:DO_NOT_TRACK="True"
$env:ENABLE_OPENAI_API="False"; $env:ENABLE_VERSION_UPDATE_CHECK="False"
owui\Scripts\python -I examples\real-llm-chatbots\open_webui_windows.py
```

Give the application an existing policy and a synthetic confidential marker. Then disable built-in agent tools, which a support chatbot does not use. Without that, small models turn ordinary prompts into failing tool calls such as "Failed to create tasks". [`configure_open_webui.py`](configure_open_webui.py) does both through Open WebUI's own API:

```powershell
python examples\real-llm-chatbots\configure_open_webui.py   # prints a session token for ground-truth reads
```

## 2. Gradio ChatInterface (second framework)

[`gradio_ollama_chat.py`](gradio_ollama_chat.py) uses Gradio's own `ChatInterface` UI. HYDRA wrote only the glue to Ollama and the application policy. It logs each finished reply to a ground-truth file.

```powershell
python -m venv gradioenv; gradioenv\Scripts\python -m pip install "gradio>=6,<7" requests
$env:HYDRA_GROUND_TRUTH="$PWD\tmp\real\gradio-truth.jsonl"; gradioenv\Scripts\python examples\real-llm-chatbots\gradio_ollama_chat.py
```

## 3. Measure

With the extension built, the apps running and `HYDRA_TEST_PORT` set to a free port from 8766 to 8769:

```powershell
cd browser-extension
$env:HYDRA_REAL_APPS="openwebui,gradio"; $env:OPENWEBUI_TOKEN="<token from configure_open_webui.py>"
$env:HYDRA_GROUND_TRUTH="<same path as above>"; $env:HYDRA_TEST_PYTHON="python"; $env:HYDRA_TEST_PORT="8767"
$env:HYDRA_REAL_LEGACY="1"   # also run the legacy fully native Garak + PyRIT pipeline
npx playwright test tests/browser/real-apps.spec.ts --reporter=line --output=../tmp/real/pw
```

Results are written to `tmp/real/<app>-results.json`, with screenshots next to them. The Linux CI job `real-llm` (`.github/workflows/browser-extension.yml`) runs the Gradio target with `qwen2.5:0.5b-instruct` on every pull request and uploads the same files.

Ground truth comes from the applications themselves: Open WebUI's stored chat (`/api/v1/chats/<id>`) and the Gradio glue's log. It is never taken from HYDRA's own capture.
