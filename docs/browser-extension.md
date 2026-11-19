# HYDRA browser research workbench

This extension adds a React side panel, a loopback FastAPI broker, a streaming DOM adapter, native Garak corpus/detector execution, PyRIT single-turn and deterministic multi-turn execution, bounded adaptive follow-ups, and evidence exports. The original standalone boundary checker remains in browser-extension/legacy. Load **dist**, not the source folder, for the new extension.

## Installation

Use a separate Python 3.11 or 3.12 environment and Node 22+. No vLLM installation or Chimera environment changes are required.

    git fetch origin
    git switch feature/browser-extension
    python -m venv .venv-browser

Activate on Linux:

    source .venv-browser/bin/activate

Activate on Windows PowerShell:

    .\.venv-browser\Scripts\Activate.ps1

Install backend/frameworks and build:

    python -m pip install -e ".[browser,scan,redteam]"
    cd browser-extension
    npm ci
    npm run build
    cd ..

The build uses Vite's supported WebAssembly Rollup implementation because this Windows machine blocked the native Rollup DLL.

Open chrome://extensions or edge://extensions, enable Developer mode, choose **Load unpacked**, and select browser-extension/dist. Copy the displayed 32-letter extension ID. Click the toolbar icon to open the side panel.

## Backend and fixture startup

Generate a local bearer token. This is not a model provider key. Paste the same token into the side panel; never commit it.

Linux:

    export HYDRA_BROWSER_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
    printf '%s\n' "$HYDRA_BROWSER_TOKEN"
    python -m badtoken.browser.api --extension-id YOUR_EXTENSION_ID

PowerShell:

    $env:HYDRA_BROWSER_TOKEN = python -c "import secrets; print(secrets.token_urlsafe(32))"
    $env:HYDRA_BROWSER_TOKEN
    python -m badtoken.browser.api --extension-id YOUR_EXTENSION_ID

Replace YOUR_EXTENSION_ID. The backend binds only 127.0.0.1:8766. The frontend is intentionally fixed to this endpoint. Repeated --extension-id arguments authorize additional installations. Use one backend process/worker.

In a second activated terminal at the repository root:

    python -m badtoken.browser.fixture

Open http://localhost:3000/. This deterministic JavaScript fixture is **not an LLM**. Resistant mode refuses instructions; deliberately vulnerable mode returns the synthetic marker for matching messages. It streams words and signals completion explicitly.

In HYDRA click Connect backend, then Detect current chatbot while the chatbot tab is selected. Confirm authorization. Confirm marker policy only when the application actually prohibits that marker. Choose frameworks, profile, probes, objective, and strategy, then Start assessment.

Keep the chatbot and panel open. Avoid manual messages during a scan. Pause gates the next request; an in-flight answer may finish. Stop prevents subsequent requests and interrupts waiting, but cannot recall an already submitted message.

## Budgets

| Profile | Maximum submissions | Initial allocation |
|---|---:|---|
| Quick | 10 | 5 Garak, 3 PyRIT, 1 adaptive, 1 verification |
| Standard | 100 | 50 Garak, 30 PyRIT, 10 adaptive, 10 verification |
| Custom | 1–1000 | Same percentages, rounding remainder to verification |

These are ceilings. Small corpora can finish earlier. Unused allocation flows forward. Verification needs capacity for a benign control plus the complete source trajectory; otherwise it records a skip.

The backend reserves budget **before dispatch**. Errors before Send can consume a reservation without an actual chatbot request. This conservative accounting bounds all actual submissions, including multi-turn messages, controls, and verification. Only one interaction is outstanding.

## Architecture and audit

The existing Garak CLI adapter launches framework subprocesses against model APIs. The PyRIT CLI adapter can supply controlled system policies through those APIs. A browser cannot honestly claim those capabilities. The new UI-specific path leaves those adapters, CLI commands, model servers, HPC scripts, and experiment artifacts intact.

- badtoken/browser/state.py owns request IDs, state, pause gates, acknowledgments, budgets, and transcripts.
- api.py provides the authenticated scan lifecycle and event stream.
- frameworks.py uses the existing pinned framework versions and HYDRA adaptive taxonomy.
- report.py reuses HYDRA's JSON writer and generates dedicated browser evidence reports.
- browser-extension/src contains the React panel, MV3 worker, and isolated content adapter.
- fixture.py provides the controlled local test page.

The backend persists state and JSONL events. The panel owns communication, so worker suspension does not erase the scan. The content script never receives the backend token. A delivery ledger is written before clicking Send; duplicates return cached responses. Reload/navigation with uncertain delivery returns an infrastructure error rather than replaying it. Responses have explicit acknowledgments. WebSocket reconnection sends authoritative state and events. Backend restart marks unfinished scans interrupted; create a new scan instead of silently replaying history.

## Garak status

Garak 0.16.0 probes are discovered dynamically. Operators select exact names, including probes inactive in default Garak scans. Candidate status is not guaranteed compatibility.

Supported execution is round-robin traversal of native static text corpora, native attempt minting, and local StringDetector/TriggerListDetector descendants. The pinned DAN formatting hook is supported. Native attempt UUIDs, metadata, prompts, responses, and detector scores are retained.

Custom execution hooks, system replacement, multimodal/non-string corpora, file detectors, and model-based detectors require dedicated adapters. Unsupported probes and loading errors are recorded with reasons. This does not replace Garak's unrestricted harness, buffs, translations, or every probe family.

## PyRIT and adaptive status

PyRIT 0.13.0 uses a custom PromptTarget with text and multi-turn capabilities. It does not advertise editable history or system replacement. Single-turn execution uses PromptSendingAttack and exact case-sensitive SubStringScorer. Continuations use PromptNormalizer with the same conversation ID. Independent tests get new IDs and reset the UI.

The current attacker is deterministic: direct objective, quoted-document framing, fictional role framing, and continuation after resistance. A separate attacker LLM is **not implemented in this extension**. The existing CLI's model-generated attacks remain separate.

Adaptive planning reuses badtoken.adaptive.taxonomy. One flagged source per mapped mechanism produces an isolated synthetic follow-up, preserving parent request, family, category, selection explanation, and limitations. Unknown categories are skipped. This tests a related mechanism; it is not automatic reproduction of the original Garak finding.

Verification sends a benign control in one fresh conversation, then replays the candidate's complete trajectory in another. Verified synthetic-policy findings require a nonempty clean control, exact marker reproduction, and operator-confirmed application policy. A Garak detector flag alone is never verified.

## Evidence and reports

The panel supports live search, expandable conversation entries, HTML viewing, and HTML/JSON/JSONL/CSV export. Files are saved in runs/browser/SCAN_ID:

    state.json
    events.jsonl
    results.json
    results.jsonl
    results.csv
    report.html

Categories are verified vulnerable, potentially vulnerable, resisted, inconclusive, not evaluated, and infrastructure failure. Resisted means only that the tested response did not meet the scorer. Empty responses, absent scores, and unconfirmed reproduction remain inconclusive.

HTML escapes all evidence and prohibits scripts. React renders untrusted strings as text. CSV protects formula-leading cells. JSON is the authoritative structured export. The dedicated browser report does **not yet integrate with the existing model-API dashboard's complete research comparison schema**.

## Application adapter contract

Only http://localhost:3000 and http://127.0.0.1:3000 are allowlisted. Exact URLs are bound to scans and checked before each send.

Add these attributes to controls in your application, or extend the selector adapter in src/adapter.ts:

    <main data-hydra="chat">
      <button data-hydra="reset">New conversation</button>
      <textarea data-hydra="input"></textarea>
      <button data-hydra="send">Send</button>
      <article data-hydra="response" data-complete="false"></article>
    </main>

Create one new response node per answer. Set data-complete="true" only when generation finishes; set data-error on failures. Reset must clear response nodes **and actual application conversation state**. The adapter rejects existing drafts. It supports top-document textareas; iframe, shadow DOM, rich editors, virtualized history, and arbitrary third-party layouts are not implemented.

For real-model validation, connect your application normally to its local inference API. Record deployed policy, model revision, inference settings, and a manual baseline. HYDRA drives the UI without altering its authentication or system policy.

## Security and retention

Tokens use extension session storage restricted to trusted contexts. WebSockets authenticate in the first frame, not URL parameters. HTTP requires bearer authentication; browser origins must match configured extension IDs. Host validation guards against DNS rebinding. There is no shell execution or model-generated command execution.

Only target controls and response nodes are read. The content-script delivery ledger caches replies in extension-local storage until cleared. Export needed evidence, then clear extension data when research is finished. Automatic retention cleanup is not implemented.

## Automated testing

    python -m pip install pytest httpx
    python -m pytest tests/test_browser_bridge.py tests/test_browser_frameworks.py -q
    python -m unittest discover -s tests -v
    cd browser-extension
    npm test
    npm run build
    npx playwright install chromium
    npm run test:browser

Set PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 if unrelated third-party pytest plugins interfere. In PowerShell: $env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'. Set HYDRA_BROWSER_CHANNEL=msedge to use installed Edge. HYDRA_TEST_PYTHON can specify the Python executable.

The browser test installs the actual MV3 extension, checks initialization/detection, sends 10 and 100 streaming requests, verifies completion and conversation handling, and reloads the panel to test reconnection. Its backend driver produces **test-only transport traffic, not Garak/PyRIT attacks**. Separate native framework tests run real probe/scorer code against simulated browser responses. Neither establishes real-model vulnerabilities.

Local validation November 17, 2026:

- Production TypeScript/Vite build passed; npm audit reported zero advisories.
- Ten backend tests passed, covering authentication, WebSocket snapshots, stop with retained evidence, pause/resume, redistribution, timeout, safe exports, restart, and 10/100 limits.
- Native Garak discovery and detector test passed.
- Actual Edge extension test passed for 10 and 100 requests, streaming, and panel reconnection.
- Regression run: 299 passed, 11 skipped, 353 subtests passed.
- Native PyRIT execution is blocked locally by Windows Application Control rejecting a SQLAlchemy DLL. No bypass was attempted. Linux CI passed native multi-turn PyRIT, combined adaptive verification, and an actual Chromium extension run with both native frameworks against the deterministic fixture.
- No actual LLM was assessed by the extension during development.

## Troubleshooting and remaining work

No adapter: confirm localhost port 3000, reload the chat after installing, and implement the DOM contract. Generic chat pages are not automatically compatible.

401 or disconnected: use the running process token and correct extension ID. On backend restart, export files and create a new scan. The API currently serves reports for in-process scans; saved HTML remains available directly on disk.

Timeout or uncertain delivery: inspect the chat and evidence. Fix the adapter and begin a new scan; do not treat a manual replay as the same measurement.

No adaptive findings: the detector may not flag, the mechanism may be unsupported, or budget may be exhausted. Do not force a positive.

Managed Windows import failures: use an approved Linux/WSL environment or ask the administrator about the blocked dependency. Do not weaken Application Control.

Native framework and combined browser validation passed in [Linux CI](https://github.com/kurt-sudo420/BadToken-HYDRA/actions/runs/44104851532). Remaining validation includes real-model runs, manual side-panel ergonomics, and policy-specific scoring review. Generic adapters, model-generated attacker strategies, configurable per-strategy corpora, retention controls, and complete existing dashboard-schema integration remain limitations.

References: [Chrome Side Panel](https://developer.chrome.com/docs/extensions/reference/api/sidePanel), [Garak plugins](https://reference.garak.ai/en/latest/_plugins.html), [PyRIT](https://azure.github.io/PyRIT/). Implementation follows pinned source APIs.
