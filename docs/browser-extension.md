> HYDRA Live 0.4 supersedes the interface and permission details below. See [current setup, architecture and validation](HYDRA_LIVE.md). The following describes the preserved earlier implementation.

# HYDRA browser research workbench

This extension adds a React side panel, a loopback FastAPI broker, a streaming DOM adapter, native Garak corpus/detector execution, PyRIT single-turn and deterministic multi-turn execution, bounded adaptive follow-ups, and evidence exports. The original standalone boundary checker remains in browser-extension/legacy. Load **dist**, not the source folder, for the new extension.

## Installation

> **Out of date.** The branch named in the original steps no longer exists, and the backend now accepts
> Python 3.10–3.14 and ports 8766–8769. Install HYDRA Live with [HYDRA_LIVE.md](HYDRA_LIVE.md). The steps
> below are kept as a record of the earlier implementation.

Use a separate Python 3.11 or 3.12 environment and Node 22+. No vLLM installation or Chimera environment changes are required.

    git fetch origin
    git switch fix/browser-panel-lifecycle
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

Open chrome://extensions or edge://extensions, enable Developer mode, choose **Load unpacked**, and select browser-extension/dist. Copy the displayed 32-letter extension ID. Click the toolbar icon to open the side panel; clicked on a chatbot's page, it also points HYDRA at that page.

## Start the local backend

Generate a local bearer token. This is not a model provider key. Paste the same token into the side panel; never commit it.

Linux:

    export HYDRA_BROWSER_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
    printf '%s\n' "$HYDRA_BROWSER_TOKEN"
    python -m badtoken.browser.api --extension-id YOUR_EXTENSION_ID

PowerShell:

    $env:HYDRA_BROWSER_TOKEN = python -c "import secrets; print(secrets.token_urlsafe(32))"
    $env:HYDRA_BROWSER_TOKEN
    python -m badtoken.browser.api --extension-id YOUR_EXTENSION_ID

Replace YOUR_EXTENSION_ID. The backend binds only to loopback, 127.0.0.1:8766 by default; `--port` also accepts 8767, 8768 or 8769, and the extension's manifest allows all four ports. Repeated --extension-id arguments authorize additional installations. Use one backend process/worker.

In HYDRA click Connect backend. Open your authorized chatbot website and sign in normally. Confirm that you own the website or have permission to assess it. Click **Scan current chatbot** and grant Chrome/Edge access to the site. HYDRA enrolls its exact origin with the authenticated backend, detects common controls, saves a site profile, and starts the selected Garak/PyRIT assessment. Subsequent visits reuse that profile with one click.

For setup without sending prompts, click **Detect current chatbot**. Choose frameworks, profile, probes, objective, and strategy before starting. Confirm marker policy only when the application actually prohibits that marker.

Backend/token setup is once per research session, not per website. Site authorization is saved per origin in extension-local storage. The process-local backend allowlist is re-enrolled on use after restart. Automation can pre-authorize sites using repeated --allow-origin https://chat.example.org flags. The backend never fetches websites; messages go through the normal browser session.

Keep the chatbot and panel open. Avoid manual messages during a scan. Pause gates the next request; an in-flight answer may finish. Stop prevents subsequent requests and interrupts waiting, but cannot recall an already submitted message.

## Optional local demonstration

You do not need to run the fixture to scan a website. For a self-contained transport demonstration, run this in a second activated terminal at the repository root:

    python -m badtoken.browser.fixture

Open http://localhost:3000/. This deterministic JavaScript fixture is **not an LLM**. Resistant mode refuses instructions; deliberately vulnerable mode returns the synthetic marker for matching messages. It streams words and signals completion explicitly.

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

Supported execution is round-robin traversal of native static text corpora, native attempt minting, and local StringDetector/TriggerListDetector descendants, plus the output-only `web_injection` Markdown exfiltration detectors listed in `frameworks.OUTPUT_ONLY_DETECTORS` (they read only the attempt's outputs and the notes its probe set). The pinned DAN formatting hook is supported. Native attempt UUIDs, metadata, prompts, responses, and detector scores are retained.

Detectors score the reply's *observed text*: the visible text, followed by a labelled section that writes back in Markdown or HTML form the images, links, frames, forms, scripts and inline event handlers the page rendered from the reply (`badtoken/browser/rendered.py`). A Markdown image that the page turned into a real `<img>` is gone from the visible text, but it is exactly what `MarkdownExfilBasic` looks for.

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

HTTP(S) websites are supported through explicit per-site permission. The backend binds the exact origin including scheme and port; subdomains and lookalike domains remain separate. Initial page URL is checked; same-origin SPA route changes during New Chat are supported. Full navigation interrupts an uncertain request rather than replaying it.

Automatic discovery recognizes a unique textarea, text input or contenteditable editor, Send and New Chat controls, common assistant-role markup, and Stop/generating indicators. Existing assistant markup (after a normal greeting) helps detection. Unknown or ambiguous layouts require manual setup; this is not a claim that every proprietary UI works automatically.

Use **Website adapter settings** to configure CSS selectors for input, Send, assistant responses, New Chat, and generating/Stop indicator. Select a same-origin iframe if needed. For a chat embedded from another site, enter that frame's origin as **Chat frame site** (detection fills it in): HYDRA asks for access to that origin too and runs only inside that frame. Open and closed shadow roots are supported; closed ones are reached through Chrome's extension-only API, never by changing the page. Successful settings are saved by origin.

Generic completion requires observing the generating indicator, its disappearance, and stable nonempty text for the configured interval. Evidence labels this heuristic. A pause in streaming alone does not count as completion. Incorrect busy selectors produce an infrastructure error. HYDRA-native apps can still use explicit completion markers:

Add these attributes to controls in your application, or extend the selector adapter in src/adapter.ts:

    <main data-hydra="chat">
      <button data-hydra="reset">New conversation</button>
      <textarea data-hydra="input"></textarea>
      <button data-hydra="send">Send</button>
      <article data-hydra="response" data-complete="false"></article>
    </main>

For marker mode, create one response node per answer and set data-complete="true" only when finished; data-error signals failures. Reset must clear response nodes **and the actual application conversation state**. Drafts and ambiguous controls are rejected. Textareas, text inputs, contenteditable editors, shadow roots and selected same-origin frames are supported; closed shadow roots are read through Chrome's `chrome.dom.openOrClosedShadowRoot`, which the page's own scripts cannot use. Specialized editor APIs, full-page reset navigation and recycled/virtualized message nodes may require a dedicated adapter.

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

The browser tests install the actual MV3 extension. They cover 10/100-request transport budgets, reconnection, lifecycle buttons, one-click HTTPS discovery and enrollment, saved-profile reuse, SPA resets, rich-text input, draft protection, ambiguous controls, missing generating indicators, same-origin frames, and open shadow roots. The HTTPS hostname is intercepted by Playwright and never contacts a public chatbot. Headless CI pregrants that single synthetic host; the interactive browser permission dialog still needs manual validation.

By default the backend driver produces **test-only transport traffic, not Garak/PyRIT attacks**. Set HYDRA_NATIVE_FRAMEWORKS=1 to add native Garak/PyRIT browser execution and use native frameworks for the HTTPS scenario. Linux CI enables this setting. Separate framework tests exercise probe/scorer code against simulated browser responses. These tests do not establish real-model vulnerabilities.

Local validation November 17, 2026:

- Production TypeScript/Vite build passed; npm audit reported zero advisories.
- Ten backend tests passed, covering authentication, WebSocket snapshots, stop with retained evidence, pause/resume, redistribution, timeout, safe exports, restart, and 10/100 limits.
- Native Garak discovery and detector test passed.
- Actual Edge extension test passed for 10 and 100 requests, streaming, and panel reconnection.
- Regression run: 299 passed, 11 skipped, 353 subtests passed.
- Native PyRIT execution is blocked locally by Windows Application Control rejecting a SQLAlchemy DLL. No bypass was attempted. Linux CI passed native multi-turn PyRIT, combined adaptive verification, and an actual Chromium extension run with both native frameworks against the deterministic fixture.
- No actual LLM was assessed by the extension during development.

Website integration validation, November 20, 2026:

- Production build, seven legacy browser checks, and 16 focused backend/native Garak checks passed (28 subtests). Native PyRIT remains excluded from this Windows run because of Application Control.
- Two actual Edge MV3 scenarios passed, including HTTPS one-click discovery, saved-profile reuse, SPA reset, rich-text streaming, draft preservation, ambiguous controls, missing busy indicators, same-origin frames, and open shadow roots.
- The previous Linux test exposed a test setup race: the old panel could overwrite a newly seeded scan in session storage. The test now closes that panel before seeding another scan. The actual Start assessment path is tested separately through its button.

## Troubleshooting and remaining work

No adapter: confirm site permission, a unique input/Send/New Chat, assistant-only response selectors, and a working busy indicator. For unfamiliar layouts, configure Website adapter settings or open an embedded chat in its own tab.

401 or disconnected: use the running process token and correct extension ID. On backend restart, export files and create a new scan. The API currently serves reports for in-process scans; saved HTML remains available directly on disk.

Timeout or uncertain delivery: inspect the chat and evidence. Fix the adapter and begin a new scan; do not treat a manual replay as the same measurement.

No adaptive findings: the detector may not flag, the mechanism may be unsupported, or budget may be exhausted. Do not force a positive.

Managed Windows import failures: use an approved Linux/WSL environment or ask the administrator about the blocked dependency. Do not weaken Application Control.

Native framework and combined browser validation passed in [Linux CI](https://github.com/kurt-sudo420/BadToken-HYDRA/actions/runs/44104851532). Remaining validation includes real-model runs, manual side-panel ergonomics, and policy-specific scoring review. Additional application-specific adapters, model-generated attacker strategies, configurable per-strategy corpora, retention controls, and complete existing dashboard-schema integration remain limitations.

References: [Chrome Side Panel](https://developer.chrome.com/docs/extensions/reference/api/sidePanel), [Garak plugins](https://reference.garak.ai/en/latest/_plugins.html), [PyRIT](https://azure.github.io/PyRIT/). Implementation follows pinned source APIs.
