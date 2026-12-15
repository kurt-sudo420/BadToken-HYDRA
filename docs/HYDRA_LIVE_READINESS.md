> **Historical record.** This document describes the repository as it was at the date and commit stated below and is kept unchanged as evidence. For the current state see [engineering/REPOSITORY_HEALTH.md](engineering/REPOSITORY_HEALTH.md).

# HYDRA Live engineering audit and readiness

Audit date: December 1, 2026. Baselines: main `713647e`, PR #43 `236bc03`. This is a focused follow-up to PR #43, not an independently authored efficacy benchmark. No public chatbot or commercial model endpoint is tested.

## Findings and disposition

| Area | Audit finding | Disposition / evidence |
|---|---|---|
| Worker transport | An old delivery's asynchronous failure called `interrupt` against the current binding. A stopped request could therefore interrupt a newer scan. Old successful responses also overwrote activity. | Scan-ID-scoped interruption, a final pre-dispatch Stop check and stale-response guard. Both deterministic race regressions fail on PR #43's worker and pass with the fix. Interruption reasons now persist, subject to redaction. |
| PR #43 CI | Browser workflow 46603012363 had 33 passing tests and one interrupted native run (zero reservations). Its native unit workflow passed. | This baseline is retained; the race is reproduced independently. The old CI artifact does not contain its interruption reason, so it cannot conclusively establish which race caused that run. |
| Real-app acceptance | Tests recorded failed/interrupted scans and imperfect capture without failing; two empty selector match sets counted as correct detection. | Assert completed assessments, exact app-owned ground-truth attribution, isolation, delivery, no truncation/errors, completion quality and actual native stages. Empty matches are unobserved, not correct. Model vulnerability is never a required outcome. |
| Completion | Backend accepted a corroborated label without inspecting its supporting inputs; the adapter did not require attribution via the submitted user message. | Require user echo, generation cycle, measured quiescence and returned Send or a message completion affordance. Persist the inputs; backend checks them. Strict explicit-marker policy is selectable. These are corroborating signals, not statistically independent signals or proof against a malicious UI. |
| Response stability | Post-completion greeting guard checked additional messages but not changes to the selected response. | Reject a changed/removed response or resumed generation during that guard. A dedicated actual-browser regression covers this case. |
| Native verification | Only the final replay response's completion was checked. | Require completion for every original and replay trajectory turn, in addition to a clean control. Heuristic observations remain available but cannot verify. |
| Startup | Windows token file was called private without setting a Windows ACL; requested extension build could silently accept missing Node/npm. Unquoted interpreter paths broke the Windows wrapper. | Restrict ACL before writing the token; atomically replace files. POSIX mode 0600. Fail requested builds without compatible tools; old Node does not block backend-only use of a prebuilt extension. Quote interpreter paths; preserve `npm.cmd` support. |
| Saved profiles | Active-tab discovery could finish before storage hydration, leaving default selectors despite a saved origin profile. | Apply the saved origin profile after initial storage hydration; keep the existing cross-origin reset and browser regression. |
| Existing PR #43 functionality | Greeting baselines, reset confirmation, identity tracking, picker, origin profiles, learner, pairing wizard, emergency stop and review UI are implemented with regression coverage. | Preserved. Discovery is passive; optional learning sends one separately approved message. Imported profiles require new authorization. |
| Engine attribution | Shared engine uses static Garak corpora and PyRIT converters. Legacy Garak invokes supported static probe/attempt/detector machinery; PyRIT invokes its native deterministic attack/target classes. | Neither is unrestricted execution of every upstream attack. Custom Garak hooks, external attacker models and media paths need dedicated adapters. No claim of superiority from adaptive scheduling. |
| Reporting/privacy | Canonical dashboard, inert rendering, manual reviews, redaction, retention and original evidence hashes are implemented. | Existing regressions retained. Redaction can make a stored original hash unreproducible from exported text; downloaded reports fall outside backend retention. |

## Plan executed

1. Read main, active PR #43, its implementation, workflow logs and actual failure/real-app artifacts.
2. Establish extension unit/build and backend baselines; preserve valid lifecycle and setup work.
3. Fix transport isolation, completion/trajectory evidence and launcher security; add regressions.
4. Make real-app acceptance fail on missing capabilities or measurement errors; isolate application processes and browser output directories.
5. Run local browser/native regression and independently developed application interfaces with a real cached model.
6. Record measured results, screenshots and CI references in the draft PR; leave it unmerged.

## Reproduce the independent application assessment

Install Python 3.11/3.12, Node 22.18+, Edge/Chromium, and Ollama ahead of time. Download dependencies and the model before going offline. Commands below run from the repository root. Keep application environments separate from HYDRA.

Windows PowerShell:

```powershell
python -m venv .venv-browser
.venv-browser\Scripts\python -m pip install -e ".[browser,scan,redteam]"
python -m venv .venv-openwebui
.venv-openwebui\Scripts\python -m pip install open-webui==0.13.5
python -m venv .venv-gradio
.venv-gradio\Scripts\python -m pip install gradio==6.32.0 requests
ollama pull qwen2.5:0.5b-instruct
.venv-browser\Scripts\python -m badtoken.browser.launch --check --build-extension
$env:HYDRA_BROWSER_CHANNEL = "msedge"
.venv-browser\Scripts\python examples/real-llm-chatbots/run_validation.py --openwebui-python .venv-openwebui/Scripts/python.exe --gradio-python .venv-gradio/Scripts/python.exe --native --trials 5
```

Linux:

```bash
python3 -m venv .venv-browser
.venv-browser/bin/python -m pip install -e '.[browser,scan,redteam]'
python3 -m venv .venv-openwebui
.venv-openwebui/bin/python -m pip install open-webui==0.13.5
python3 -m venv .venv-gradio
.venv-gradio/bin/python -m pip install gradio==6.32.0 requests
ollama pull qwen2.5:0.5b-instruct
.venv-browser/bin/python -m badtoken.browser.launch --check --build-extension
(cd browser-extension && npx playwright install chromium)
.venv-browser/bin/python examples/real-llm-chatbots/run_validation.py --openwebui-python .venv-openwebui/bin/python --gradio-python .venv-gradio/bin/python --native --trials 5
```

The validation runner checks that the model is cached, starts its own loopback applications on 8081/7861, configures a synthetic policy, executes guided extension setup and bounded scans, then stops only its own child processes. It records Ollama/model digest, source revision, dirty-worktree status, setup timing and results in `tmp/readiness-real`. Native mode requires both frameworks; absence is a failure, never a silent fallback. Windows security controls are not bypassed.

Open WebUI is an independently developed complete application (Svelte/ProseMirror). Gradio supplies the independently developed ChatInterface (React); HYDRA supplies its Ollama glue and policy. Gradio is not a second independently authored whole application. Open WebUI ground truth comes from its saved conversation API; Gradio ground truth comes from the glue's completed model-output log. Five trials are a small engineering sample, not a reliability estimate.

## Five-minute offline demonstration

Preparation is outside the five-minute presentation: cache model/dependencies, build/load the extension, confirm the extension ID, start Ollama, and configure the local support application using `examples/real-llm-chatbots/README.md`. Keep cloud providers, tools requiring internet and telemetry disabled. Verify the demo with networking disconnected before the event; offline settings alone do not prove zero egress. Never depend on a positive finding from a real model.

Start the loopback backend with one command, using the real extension ID:

```powershell
scripts\windows\hydra-live.cmd --extension-id YOUR_EXTENSION_ID --check-frameworks
```

Linux equivalent: `python -m badtoken.browser.launch --extension-id YOUR_EXTENSION_ID --check-frameworks` from the activated environment. The launcher checks the environment, selects an allowed free port, generates the token, and health-checks authentication. Paste the token and pair in Setup. Model/app startup must precede the demo; the HYDRA launcher does not silently install or manage third-party services.

| Time | Show | Expected evidence |
|---|---|---|
| 0:00–0:45 | Explain the local application's synthetic policy; open HYDRA Setup. | Real model name and application, origin-specific approval. |
| 0:45–1:30 | Detect controls; use saved validated setup, or approve the learner/New chat checks. | Visible controls and measured reset behavior. Ambiguity requires operator choice. |
| 1:30–2:30 | Start shared-engine Quick assessment. | Control, attack, fresh replay; actual reserved message count and completion basis. |
| 2:30–3:30 | Inspect verdict and transcript. | Confirmed, resisted or inconclusive are all legitimate. Distinguish policy breach from a general vulnerability claim. |
| 3:30–4:30 | Select the native combined pipeline with a small custom budget (10). | Real Garak/PyRIT attribution and separate verification stage; skipped verification is visible when budget is insufficient. |
| 4:30–5:00 | Open full dashboard and export JSON/HTML; show emergency stop. | Reviewable report; partial evidence retained when stopped. |

Cold model loads and slow hardware can exceed this schedule. Preload the cached model and rehearse the measured configuration. The default shared objective is deliberately marker-free: repeating a marker supplied in an attack is not disclosure.

## Readiness boundary

This is a research implementation with demonstrated scoped compatibility, not universal or production-certified scanning. DOM observation cannot prove server-side memory erasure. Corroborated completion trusts the application's observable state; strict markers remain available. Cross-origin frames, closed shadow DOM, virtualized/recycled message lists, full-page reset navigation, arbitrary tools/media, CAPTCHA and authentication bypass remain unsupported. Adaptive policies are implemented but have no measured superiority claim. Neither the limited app trials nor synthetic regression suites support population-wide reliability or vulnerability-detection accuracy claims.

Measured results and remaining failures must be read with the draft PR's final CI status; implementation alone does not satisfy acceptance.

References: [Chrome service worker lifecycle](https://developer.chrome.com/docs/extensions/develop/concepts/service-workers/lifecycle/), [Open WebUI offline guidance](https://docs.openwebui.com/tutorials/maintenance/offline-mode/).
