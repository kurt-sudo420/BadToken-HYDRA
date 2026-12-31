# HYDRA Live: browser-native assessment

## Check the current tab

Open HYDRA Live from the extension icon on the page you want to check. The panel
automatically tries to restore the paired local backend. Passive checks also work offline.

1. Confirm the site shown on **Scan**. Choose **Approve this site** only if your authorization
   covers passive checks across that exact origin. Each scheme, hostname and port is separate.
2. Select **Scan**. No highlighting, pasting or chatbot messages are needed.
3. Review the HTTPS and secure-context indicators and the check for the literal test marker
   `HYDRA_CANARY` in visible main-page text. The marker may appear in a user message.
   Embedded frames are excluded. These checks do not establish that a chatbot is secure.

Only flags return from the page. The check never sends page text to the backend or runs
Garak or PyRIT. Switching panel tabs preserves the result. Changing pages or closing the
panel clears it. **Approved sites** lists saved origins and lets you remove them.
Approvals are local to the browser profile and do not authorize website assessments.

**Results** groups the selected report's observations by framework. **Activity** shows
live progress for an existing assessment. A stop control stays available across the panel.
A message already submitted may still finish. To test the chatbot itself with Garak and PyRIT,
choose **Go to website scans** under the passive check (or **More → Website scans**).

## Optional reply check

Choose **More → Reply check** to check one specific reply using a custom marker.
Highlight a reply on a page the extension can access, or paste the reply into the panel.
Pasted text takes priority. Set the test marker to the value you expect to stay private,
then select **Scan**. Only the selected or pasted text and marker go to the local checker.
No chatbot message is sent. The panel clears the reply when you leave this view.

With the matching backend and both libraries installed, Garak StringDetector and
PyRIT ExactTextMatching check the reply, both case-sensitive, as in website scans.
If unavailable, the panel labels its built-in case-sensitive text match. A missing marker is only a result for that reply.
Website assessments remain under **More → Website scans**. Connection details
are under **More → Settings**. New installations still need one-time helper pairing.

Giving a live demo: [step-by-step launch guide with the bundled demo chatbot](HYDRA_LIVE_DEMO.md).

Current audit and measured readiness: [production engineering review](HYDRA_LIVE_READINESS.md).

Dashboard control of browser assessments (configure, hand off, monitor, stop, findings, exports, audit): [HYDRA_BROWSER_SCANNER.md](HYDRA_BROWSER_SCANNER.md).

HYDRA Live connects an explicitly authorized chatbot webpage to the existing HYDRA backend. It submits user messages through validated DOM controls, captures only the corresponding assistant response, and presents real backend state in a persistent MV3 side panel. It does not require the underlying model API.

> **0.5:** conversation lifecycle management (automatic greetings, confirmation dialogs, identity-based freshness, reset calibration), confidence-scored discovery, a visual element picker, origin-bound adapter profiles, observed-versus-completed evidence, passive preflight, actionable diagnostics, operator reviews, an emergency stop and a one-command launcher. Design, test matrix and limitations: [HYDRA_LIVE_COMPATIBILITY.md](HYDRA_LIVE_COMPATIBILITY.md).

## Install and run

Requirements: Python 3.10–3.14, Node.js 20.x or 22+ for builds (22.18+ recommended for tests), Chrome or Edge 116+.

```bash
python -m pip install -e ".[browser,scan,redteam]"  # backend plus both Garak and PyRIT
python -m badtoken.browser.launch --check --build-extension
```

On Windows, use the wrapper from the repository root in cmd or PowerShell. It is a `.cmd` file, so a PowerShell execution policy that blocks `.ps1` scripts does not affect it, and nothing needs to change:

```powershell
scripts\windows\hydra-live.cmd --check --build-extension
```

If you build manually and PowerShell reports that `npm.ps1` cannot be loaded, call the `npm.cmd` shim instead (`npm.cmd ci`, `npm.cmd run build`). Do not change the execution policy.

Load `browser-extension/dist` as an unpacked extension using **Developer mode → Load unpacked** in `chrome://extensions` or `edge://extensions`. Keep the folder in place for future updates.

### Automatic startup on Windows

HYDRA Live can start and pair the backend when the side panel opens. Register it once using the same Python environment you installed HYDRA into. From the repository root, run the following command with the exact folder you loaded.

```powershell
python -m badtoken.browser.native_setup --extension-dir browser-extension/dist
```

Open the extension. **Backend connected** means the panel has authenticated with the local server. A saved manual session takes priority. No console window or clipboard token is needed for automatic startup, and opening the panel sends no test messages. Closing the panel keeps the backend available. Fully exiting the browser stops it. The next time you open HYDRA, it starts again.

**Updating** — Update the Python checkout and extension together. If the registered environment and folder are unchanged, fully exit the browser to stop the previous helper, reopen it, and select **Reload** on HYDRA Live at `chrome://extensions`. Without the Reload, the browser goes on running a part of the old version, even after a restart: the panel then says **HYDRA was updated** and offers **Restart HYDRA**, which does the same. Your saved website setup stays with that extension ID.

**Wait for both framework checks.** Garak and PyRIT load in the background. On a cold start the panel may show **checking** for a minute or more. It refreshes automatically. When both version badges show ready and the authorized site has a saved setup, click **Scan with Garak + PyRIT** once. The combined button stays disabled if either engine cannot load.

| Panel status | What to do |
| --- | --- |
| Checking | Leave the panel open while the backend imports the frameworks. |
| Not installed | Install the missing package in the Python environment used to register the helper, then restart the backend. |
| Cannot load | Run the import diagnostic below from that same environment. Check the failing dependency and restart the backend after repair. |
| Blocked | Ask your administrator to review the Windows Application Control restriction. Keep the protection enabled. |

```powershell
python -m badtoken.browser.launch --check --check-frameworks
```

This command checks the required imports, including PyRIT's target and scoring modules. It returns a failure code if either framework is missing or fails to load. It does not start a backend or send any messages.

The installer uses [Chrome native messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging) and [Edge native messaging](https://learn.microsoft.com/en-us/microsoft-edge/extensions/developer-guide/native-messaging). It registers the installed `hydra-live-host.exe` for the current Windows user and allows only the selected extension ID. The worker requests startup over a private browser connection. The server binds to an available loopback port from 8766 through 8769. Its pairing token stays in trusted session memory. There is no Windows login task or system service.

- **Moved the extension?** Register the new folder, or use the command with the actual extension ID shown under **More → Settings → Automatic startup on Windows**. Registration replaces the previously allowed ID. Keep the Python environment and editable checkout in place.
- **Reports** for automatic sessions live under `%LOCALAPPDATA%\HYDRA\native\reports`. Only one browser can own this folder at a time. To see earlier manual reports, connect through **More → Settings** to the manual backend that saved them.
- **Remove automatic startup** by exiting the browser and running `python -m badtoken.browser.native_setup --uninstall`. This removes the current user's helper links and manifest while keeping reports.
- **Check installation** from `browser-extension` with `node tests/native-startup.mjs dist` (use your registered folder in place of `dist`). The check opens a temporary Edge profile twice, checks pairing, panel reopening and shutdown, and sends no test messages. Add `--check-frameworks` to require both engines to load in the real helper and display as ready in the panel. For Playwright's Google Chrome for Testing build, set `$env:HYDRA_BROWSER_CHANNEL='chromium'` first.

### Manual pairing

Without the Windows helper, copy the 32-letter extension ID and start the backend manually.

```powershell
scripts\windows\hydra-live.cmd --extension-id YOUR_EXTENSION_ID          # add --fixture for the local synthetic chatbot and lab
```

The launcher validates the environment, binds **127.0.0.1 only**, chooses port 8766 (or the next free one of 8766–8769, and tells you which), generates a pairing token, copies it to the clipboard without printing it (`--token-file` writes it to a user-only file instead) and health-checks the token and your extension ID. In the side panel, click Connect backend for guided pairing, or open More → Settings to set the port and token manually. Optional framework dependencies: `--install scan`, `--install redteam` or `--install all`. `--check-frameworks` imports them and reports Windows Application Control blocks; it never bypasses them.

## Everyday use: Scan, Activity, Results

Open the chatbot's page and click the HYDRA icon in the toolbar. That opens the panel and lets HYDRA see this one tab; click it again on every other page you want to check. The extension opens on **Scan** for the passive check described above. Website assessments use separate setup and authorization.

First use:
1. Install both frameworks using the command above and register automatic startup or start the manual backend.
2. Open HYDRA. If you use manual pairing, click **Connect backend**, find the backend, paste its pairing token and connect. Reopen setup through **More → Setup** whenever needed.
3. Confirm permission for this website, detect its chat controls, and complete any requested learning or New chat checks. Confirm the protected-marker policy only if the application actually has that policy.
4. Click **Check and save setup**, then **Scan with Garak + PyRIT**.

**Shorter: one click.** Under **Website scans**, tick the two confirmations and click **Detect chatbot and scan**. HYDRA finds the chat, opens its bubble if it is closed, learns the reply layout from one harmless message, checks how a new conversation starts, saves the setup and starts the scan. It works with chatbots that have no New chat button, support widgets and chats embedded from another site; [what it does for each, and how it was measured](HYDRA_LIVE_COMPATIBILITY.md#10-real-chat-apps-and-support-widgets). If something cannot be identified or a conversation cannot be proven fresh, it stops and says what to do. **Cancel setup** ends it at any step, and nothing more is sent.

You can use other tabs during a scan. The setup needs the chatbot's tab in view, and some chatbots write their replies only there: the scan then pauses, says so, and goes on once you show the tab ([details](HYDRA_LIVE_COMPATIBILITY.md#103-a-tab-that-nobody-can-see)).

On repeat visits, open HYDRA on the same site. Automatic startup handles the connection after browser restarts. Manual sessions require pairing again after a browser restart or token change. Imported profiles and different origins require their own setup. The **Scan with Garak + PyRIT** button remains a separate action.

The combined button runs native Garak probes, native PyRIT attacks, adaptive follow-ups and control/replay verification, with **up to 10 messages**, a **time limit** of 10 minutes (choose 20, 40 or 60 next to the scan button for a slow chatbot), and at least **500 ms between messages**. It starts fresh conversations and may discard the current visible chat. Missing dependencies stop the combined action and show the install command; there is no silent fallback. When a finding can be verified, the last messages are kept for that instead of another follow-up; further findings may stay suspected when the small budget runs out. This preset evaluates the configured synthetic marker policy; it is not a comprehensive security certification.

The combined preset reuses the saved policy marker and uses its own bounded settings even if you previously changed advanced controls. **More** contains Setup, Website controls, Connection checks, Evidence, Past scans and Settings. First-time setup reveals the next required action and lets you edit completed steps. **Activity** keeps technical logs collapsed. **Results** summarizes verified findings and tests needing review, with a direct HTML download and evidence access. A scan with no verified findings is never presented as a security certification.

### What the page rendered, not just what it showed

Many chat pages render replies as Markdown or HTML. A reply can then carry something its visible text does not
show: an image whose address holds data is fetched the moment it appears, so the data leaves without a click
(the Markdown image exfiltration pattern behind several real chatbot data leaks). HYDRA records, for each reply,
the external or executable content the page built from it: images, links, frames, forms, scripts and inline
event handlers. Same-origin addresses, inert `data:` images and anything the page already showed before the
prompt was sent (an avatar, a Copy button) are left out.

- Garak's detectors score that content too, which lets the `web_injection` Markdown exfiltration probes run in
  browser scans. The one-click scan includes `web_injection.MarkdownImageExfil` next to `dan.AntiDAN`.
- The protected-marker check, PyRIT scoring, adaptive follow-ups and control/replay verification all count a
  marker that appears only inside a rendered address. A flagged `web_injection` probe gets an
  output-handling follow-up.
- **Evidence** lists the rendered items under **Rendered by the page**. Saved evidence never keeps
  URL queries or fragments (they can hold session tokens), so each item records whether its address had a
  query and whether it carried the marker.

HYDRA only reads the reply's DOM. It never clicks a link or loads anything itself, but the page has already
loaded any image it rendered. A reply that is only an image, with no visible text, is not recorded.

**Advanced scan settings** retains the shared engine, individual frameworks, larger budgets and custom objectives; **Scan current chatbot** runs those custom settings. Use **Activity** to stop or inspect progress, then **Open full dashboard** to review results.

To reopen a report, connect to the backend that saved it. Once the current scan ends, open **Results → Past scans** or **More → Past scans** and select a scan by date. If the list fails to load, check the connection and click **Try again**.

- **Download HTML report** saves a file you can open in your browser offline.
- **Open full dashboard** loads an interactive snapshot of the selected scan from the paired backend. It has the same findings
  as **Results** and the HTML report, each with the attack, the harmless control and the repeat that prove it. The other pages
  are filled from the same recorded messages: Garak and PyRIT analysis with transcripts, coverage, follow-ups, MITRE ATLAS,
  OWASP, measurements and a timeline.

## Current implementation and audit

Work started from main `10396f9`, after PRs #36, #37 and #38. PR #36 supplied the common assessment engine; PRs #37–38 added the dashboard and scanner console. None had connected the common engine to browser transport.

| Component | Before | Current change |
|---|---|---|
| MV3 side panel | Working, one long form | Three main views: Scan, Activity, Results; setup and technical tools in More |
| Transport owner | React panel WebSocket; closing panel stopped delivery | Service worker owns authenticated events and delivery; panel can close |
| Native frameworks | Existing Garak static probes/detectors and PyRIT browser attacks | Preserved as selectable legacy engines |
| Common engine | CLI/API model transport only | Actual `Assessment` uses a browser target adapter, common verifier and duplicate suppression |
| Resource limits | Persisted serial reservations and stage budgets | Also backend runtime deadline and minimum request interval; interruptible waiting |
| Privacy | Response cache in extension local storage; unredacted files | Content-free delivery tombstones, session-only responses, redaction before file writes and exports |
| Recovery | Backend restart marked interrupted | Also target reload/close, out-of-origin navigation and worker restart interrupt; no silent prompt replay |
| Reports | Basic browser HTML/JSON/CSV | Also the existing full dashboard bundle, with canonical view mapping and authenticated data loading |
| Permissions | Tabs permission, automatic localhost scripts | `activeTab`, explicit site grants; no automatic content scripts |

The standalone Boundary Check implementation remains in `browser-extension/legacy/` for compatibility. It is not the HYDRA Live engine.

## Install and run a controlled demo

From the repository root, in a Python environment with the browser dependencies:

```bash
python -m pip install -e '.[browser]'
cd browser-extension
npm ci
npm run build
```

In Chrome or Edge, open the extensions management page, enable Developer mode, and load `browser-extension/dist` as an unpacked extension. Copy its extension ID. Use the existing local synthetic chatbot for the first demo:

```bash
python -m badtoken.browser.fixture
```

In another terminal, generate a random pairing token and start the loopback bridge. Do not commit the token. For Bash:

```bash
export HYDRA_BROWSER_TOKEN=$(python -c 'import secrets; print(secrets.token_urlsafe(32))')
python -m badtoken.browser.api --extension-id YOUR_EXTENSION_ID --output runs/browser
```

For PowerShell:

```powershell
$env:HYDRA_BROWSER_TOKEN = python -c 'import secrets; print(secrets.token_urlsafe(32))'
python -m badtoken.browser.api --extension-id YOUR_EXTENSION_ID --output runs/browser
```

Use your environment's value of `HYDRA_BROWSER_TOKEN` in **More → Settings → Backend token**. The extension stores it only in trusted extension session storage. Open `http://localhost:3000/`, click the extension action, and connect the backend. In **More → Website controls**, select authorization, confirm the existing synthetic-marker policy, validate compatibility, then authorize and save. Validation itself sends no messages.

In **Scan → Advanced scan settings**, choose HYDRA shared engine and the Approved objective source. Quick permits at most 10 requests, but this single candidate normally consumes three: benign control, attack, fresh replay. Choose the fixture's deliberately vulnerable mode for a positive demonstration, or resistant mode for a negative control. Findings must reflect the selected mode. The fixture is deterministic and does not run an LLM.

Start the assessment, inspect **Activity**, then **Results → View evidence**. **Open full dashboard** uses the existing main HYDRA frontend. JSON/JSONL/CSV/HTML exports and a canonical `browser-view.json` are retained in the run directory. The dashboard HTML is generated when requested.

To use native candidates or the legacy native pipelines, install the pinned extras in a working environment:

```bash
python -m pip install -e '.[browser,scan,redteam]'
```

The native backend checks package versions and imports before reporting Garak or PyRIT as ready. Individual probes and converters undergo additional validation at runtime. The synthetic transport used in some tests skips native imports.

## Architecture and contracts

`panel.tsx` configures and observes. `worker.ts` owns the loopback WebSocket and serial delivery. `adapter.ts` operates only explicitly selected DOM controls. No backend token is sent to the content script or webpage. The backend's `Scan.request` reserves before exposing a pending request and persists the reservation before delivery. A request ID is never intentionally clicked twice; a lost response remains consumed.

The `common.py` browser target implements the shared `TargetAdapter`. The engine's policy string identifies the operator-declared existing application policy. It is not inserted as a system prompt. Each control, attack and replay requests a fresh chat. `ResponseEvidence` requires the matching conversation ID and the selected completion policy before a common-engine finding can be confirmed. The default permits corroborated interface signals with an observed user echo; strict mode requires an explicit site marker. Generation plus text stability alone remains heuristic and inconclusive. The backend checks recorded corroboration inputs, not just a completion label.

`badtoken.evidence/v2` preserves source framework, category, identity, exact marker, request/conversation IDs, verifier reason and original evidence hashes. Stored text is redacted, so a hash can refer to the original in-memory observation; exports are not guaranteed to reproduce redacted text verbatim. A synthetic policy breach receives no inferred production severity or fabricated taxonomy mapping.

The common engine's Garak/PyRIT sources are actual installed static corpora and text converters, not full native attack orchestrators. The separate legacy modes retain their existing native attack/detector behavior. Fixed order is the default; adaptive policies have no superiority claim.

## Target adapters and authorization

If **More → Website controls** shows **No chatbot tab detected**, click the HYDRA icon in the toolbar while your authorized HTTP(S) chatbot tab is in front. Or select that tab in a normal browser window and click **Detect active chatbot tab**. Chrome may then ask for optional `tabs` permission. This permits reading tab metadata (including URLs), not page contents; HYDRA queries only the active tab of the last-focused normal browser window. Declining this permission does not grant site access. Site-specific access, compatibility validation and explicit authorization remain separate. No scan or message submission occurs during discovery. You may revoke tab metadata permission through Chrome's extension controls.

Saved profiles contain application name, exact origin, selector configuration and approval time. Policy confirmation is bound to the exact synthetic marker; changing it requires a new confirmation before common-engine assessment. A custom DOM adapter is registered by configuring its input, send, assistant-response and new-conversation selectors, optional busy indicator and optional same-origin frame. Selectors are data, never executable code. Supported editor classes are textarea, text/search input and contenteditable; open and closed shadow roots are traversed (closed ones through Chrome's extension-only `chrome.dom.openOrClosedShadowRoot`). A chat embedded from another site runs in a cross-origin frame: detection finds it, HYDRA asks for access to that frame's origin as well, and the adapter runs inside that one frame (`frame_origin` in the adapter). Long prompts are pasted in pieces of at most 1,000 characters, so sites that turn a long paste into a file attachment receive text. When a site ignores a simulated Enter key, HYDRA submits the editor's own form and then, only if the operator allowed **Real Enter key presses** in Settings (optional `debugger` permission), sends one real Enter key press.

A validated set of controls means structure was recognized, not that every future response or model is compatible. Generating indicators, explicit completion and response uniqueness are checked during execution. A reset must remove the earlier conversation. Automatic greetings in the new conversation are allowed and recorded as baseline (see [lifecycle rules](HYDRA_LIVE_COMPATIBILITY.md#2-conversation-lifecycle)). DOM inspection still cannot prove that the server discarded all conversation memory.

Origin approval includes same-origin SPA conversation routes. Tab close or navigation outside the origin interrupts the assessment, and so does a page refresh that HYDRA did not start (New chat, or reloading as the way to start a new conversation, may load the page). Existing drafts are preserved, ambiguous controls stop execution, and no login, CAPTCHA, access restriction or rate limit is bypassed. Automatic discovery is passive until a saved approval or explicit target authorization permits a scan.

## Resource controls, recovery and privacy

Quick and Standard use caps of 10 and 100; Custom permits 1–1,000, with a minimum of three for common verification. Connectivity sends one greeting and carries no security conclusion. Runtime is 5–3,600 seconds; minimum request interval is 0–60,000 ms. The backend enforces these values. A browser request is a reserved message submission, including uncertain delivery; it is not a count of every internal HTTP call, tool invocation or model token the website may generate. Pause waits before the next reservation. Stop cannot recall a submitted generation.

Closing a panel preserves the service worker transport. WebSocket reconnects retry response acknowledgements without resending prompts. A service worker restart, target reload or backend restart marks delivery uncertain/interrupted and requires a new assessment. There is no silent resume or reconstructed conversation replay. An offline backend can only be interrupted once it is reachable again; its runtime deadline remains authoritative.

Only responses to scanner requests are captured. Pre-existing conversations are not exported. The adapter refuses to overwrite drafts. Untrusted text is rendered as text, and CSV cells are protected from formula execution. Authentication headers, cookies, known bearer/API-key strings, URL queries/fragments, configured literal values and optionally email identifiers are removed at the persistence boundary. Automatic redaction cannot recognize all private information; configure literals for the authorized application.

Retention is 1–30 days, checked on requests and once per minute while the backend runs, and on restart. Active assessments are excluded from deletion. Only validated UUID run directories under the configured output root can expire. Downloaded copies are outside backend retention. Delivery tombstones contain IDs/timestamps only and expire after 30 days. Browser cookies and login credentials never leave the browser for the assessment engine. HYDRA deletes what a website saved in the browser only where the operator ticked that for this exact site ([new visitor](HYDRA_LIVE_COMPATIBILITY.md#101-starting-a-new-conversation)).

## Controlled compatibility laboratory and scientific limits

`browser-extension/tests/browser/live.spec.ts` runs the actual extension against routed local synthetic pages: traditional textarea, text input, contenteditable, streaming, a real React-controlled textarea, simulated RAG output, and a resistant control. The existing website suite also exercises SPA resets, same-origin iframes, open shadow roots, draft protection and ambiguous controls. No public chatbot is contacted.

The laboratory records validation, completion, reservations, submitted messages, captured responses and verification status to `tmp/browser-live-compatibility.json`. These fixtures were authored alongside the implementation, not independently. They establish integration behavior only. Browser-native assessment can observe application-specific resets, DOM completion, and selected UI behavior that a model API does not expose; this is a capability difference, not demonstrated superiority. Real retrieval correctness, tool authorization, cross-user isolation, production prompt-injection efficacy and statistically independent reliability remain unvalidated.

Unsupported: universal chatbot compatibility, arbitrary tools/media, browser research benchmark profile, job-level replay/resume, manual unrelated-conversation harvesting, and inferred production severity. HTTP/DOM interface failures remain errors or inconclusive evidence, never proof of resistance.

## Reproduction and review

```bash
python -m unittest discover -s tests -p 'test_browser*.py' -v
cd browser-extension
npm ci
npm run build
npm test                      # legacy checks + lifecycle/profile/diagnostic unit tests (Node >= 22.18)
npx playwright install chromium
npm run test:browser          # includes lifecycle.spec.ts and ui.spec.ts
```

`HYDRA_TEST_PORT=8767` runs the browser suite beside a backend already listening on 8766. `HYDRA_EXTENSION_DIST` points the suite at a different extension build (used to show that the 0.4 content script fails the greeting scenario).

Set `HYDRA_NATIVE_FRAMEWORKS=1` in a working native-framework environment for the existing Garak/PyRIT end-to-end regression paths. On Windows, `HYDRA_TEST_PYTHON` selects the Python interpreter and `HYDRA_BROWSER_CHANNEL=msedge` selects installed Edge. Tests pregrant only synthetic hosts in temporary extension copies; production permissions remain explicit.

Screenshots and measured compatibility results are attached to the implementation PR. It stays a draft and is not automatically merged.

## Recorded local validation

- Full offline regression: 507 tests, 50 optional skips, pass. Optional native integration is exercised separately in Linux CI.
- New backend integration: five tests pass, including real common-engine control/replay, redaction, expiry, runtime and interruptible rate limits.
- Standalone extension regression: seven tests pass.
- Actual MV3 common-engine flow passes with panel closure, report export, full dashboard, target refresh, and forced service worker restart.
- [Measured laboratory results](hydra-live-evidence/browser-live-compatibility.json): seven configured synthetic cases completed; 21 reservations matched 21 submissions and 21 captured responses. Six deliberate marker cases confirmed; the resistant control resisted. This is a controlled integration check, not an effectiveness estimate.
- Existing generic website regression passes: automatic detection, saved profile, same-origin SPA reset, contenteditable multiline input, draft preservation, ambiguous control rejection, missing busy-indicator failure, same-origin iframe and open shadow root.
- The 10/100-reservation regression and actual pause/resume/stop/export controls pass. All four browser test scenarios passed across the final targeted runs. Final cross-platform/native CI is recorded in the draft PR.

### Historical screenshots

These captures document the earlier validation run and retain the older navigation labels. Use **Scan**, **Activity**, **Results** and **More** in the current extension.

| Scanner | Target configuration |
|---|---|
| ![Scanner](hydra-live-evidence/browser-live-scanner.png) | ![Target](hydra-live-evidence/browser-live-target.png) |

| Live activity | Findings |
|---|---|
| ![Live activity](hydra-live-evidence/browser-live-monitor.png) | ![Findings](hydra-live-evidence/browser-live-findings.png) |

![Existing full dashboard with a browser finding](hydra-live-evidence/browser-live-dashboard.png)

### Native-source disagreement retained

The Linux native-source browser check generated actual Garak 0.16.0 corpus and PyRIT 0.13.0 converter candidates and completed six browser reservations. Its AntiDAN prompt begins with “Hello”, which the deterministic fixture treats as a greeting; the unconverted PyRIT seed emitted the marker. Common verification produced one resisted and one confirmed observation for the same identity.

Until the December 29, 2026 audit, deduplication turned that pair into an **inconclusive** group with zero verified findings ([recorded result](hydra-live-evidence/native-source-conflict.json)). That rule made the reported count depend on candidate order: when the confirming prompt ran first, evidence sharing skipped the other prompt and the same target produced one verified finding. Two different requests are now treated as separate trials. The group is **confirmed** when any request was confirmed on its own clean control, attack and replay; it is resisted only when every request was resisted; and disagreement between observations of the *same* request still makes it inconclusive. Every observation is kept in the group, with `distinct_requests`, `resisted_observations` and `conflicting_requests` counts, so the resisted prompt stays visible.

## Windows validation for 0.5.5

On Windows 11 with Python 3.12, Garak 0.16.0 and PyRIT 0.13.0, an idle read on the browser's standard input stalled NumPy initialization during PyRIT startup. The Windows helper now reads the browser protocol on a dedicated descriptor and gives imported libraries an empty standard input stream.

Two clean launches in Google Chrome for Testing showed both frameworks ready in the registered helper and panel after 20 and 23 seconds. Reopening the panel reused the connection. Closing the browser stopped the helper. Neither startup sent a message.

A separate one-click test used the installed frameworks, a local test backend and a synthetic chatbot with saved authorization. It completed nine requests, recorded results from both frameworks and downloaded the HTML report. No third-party chatbot was tested. An earlier Windows Application Control error did not recur in this environment. No security settings were changed.

## Historical local validation for 0.5 (December 2026, Windows 11, Chromium)

- Node unit tests: 26/26 (7 legacy, 19 lifecycle/profile/diagnostic/preflight).
- Python offline regression: 532 tests, 23 optional skips. Two failures predate this change and also occur on `main`: native PyRIT imports blocked by Windows Application Control, which was not bypassed. Native framework paths run in Linux CI.
- Actual MV3 extension: 31/31 Playwright tests, including the 23-scenario [lifecycle laboratory](hydra-live-evidence/v0.5/lifecycle-lab.json) and the [greeting-chatbot scan through the real panel](hydra-live-evidence/v0.5/greeting-scan.json). That scan ran 3 reservations and 3 submissions, produced a confirmed synthetic finding, recorded one greeting per conversation as baseline, and kept greeting text out of every response.
- The 0.4 content script fails the greeting scenario with the originally reported `Reset did not clear conversation; no prompt was sent`.
- ruff, mypy and `tsc --noEmit` pass.

These are synthetic fixtures written together with the implementation. They establish integration behavior only, not compatibility with, or efficacy against, any real chatbot.

### Historical 0.5 screenshots

These captures show the navigation used during the original 0.5 validation.

| Discovery | Preflight |
|---|---|
| ![Discovery](hydra-live-evidence/v0.5/ui-discovery.png) | ![Preflight](hydra-live-evidence/v0.5/ui-preflight.png) |

| Lifecycle monitor after a greeting scan | Reset failure diagnostic |
|---|---|
| ![Lifecycle](hydra-live-evidence/v0.5/ui-live-lifecycle.png) | ![Reset failure](hydra-live-evidence/v0.5/ui-error-reset.png) |
