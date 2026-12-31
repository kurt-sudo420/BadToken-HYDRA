# HYDRA Browser Scanner: dashboard-controlled browser assessments

The Browser Scanner section of the HYDRA dashboard (`#/browser-scanner`) configures, monitors, controls and reports HYDRA Live browser assessments. It talks to the local HYDRA Live broker (`badtoken.browser.api`). The broker hands work to the MV3 extension, which delivers prompts on a tab the operator has authorized.

Everything in the section is backed by broker state on disk. Controls call real endpoints, and findings and metrics are computed from recorded evidence. Nothing is simulated.

Related documents:
- [HYDRA_LIVE.md](HYDRA_LIVE.md): extension install, the panel workflow and earlier validation.
- [HYDRA_LIVE_COMPATIBILITY.md](HYDRA_LIVE_COMPATIBILITY.md): the conversation lifecycle design.
- [browser-extension.md](browser-extension.md).

## Architecture

```
 ┌───────────────────────────┐   same-origin + launch token    ┌──────────────────────────────┐
 │ HYDRA dashboard (React)   │ ──────────────────────────────▶ │ HYDRA dashboard server       │
 │  #/browser-scanner        │ ◀── JSON (reads: same-site) ─── │  badtoken/hydra/api.py       │
 └───────────────────────────┘                                 │  /api/browser/* proxy        │
                                                               │  browser_console.BrokerClient│
                                                               └──────────────┬───────────────┘
                                         loopback only, Bearer pairing token, │ X-Hydra-Contract: hydra.browser/v3
                                         X-Hydra-Client: hydra-dashboard      ▼
 ┌───────────────────────────┐  Bearer token, extension Origin ┌──────────────────────────────┐
 │ MV3 extension             │ ──────────────────────────────▶ │ HYDRA Live broker            │
 │  service worker (owns     │ ◀── WebSocket scan snapshots ── │  badtoken/browser/api.py     │
 │  transport) + side panel  │                                 │  state.Scan (serial broker,  │
 │  content adapter (per tab)│                                 │  budgets, pause/stop, audit) │
 └────────────┬──────────────┘                                 │  engines: common, garak,     │
              │ validated DOM controls only                    │  pyrit (legacy pipeline)     │
              ▼                                                │  runs/browser/<scan>/        │
   authorized chatbot tab                                      └──────────────────────────────┘
```

**Handoff flow.** The dashboard cannot drive a page by itself.

1. The dashboard validates a configuration (`POST /api/scans/validate`, a dry run) and creates a *handoff*: a pending configuration bound to one authorized origin, which expires after 1 to 120 minutes.
2. The extension panel, open on that site, lists pending handoffs for the current tab's origin under **Scan → Dashboard-configured scans**.
3. The operator clicks **Start on this tab**. The panel re-checks the live tab's origin and accepts the handoff (`POST /api/handoffs/{id}/accept`). Acceptance is allowed only from the extension origin. It merges the site's saved and validated adapter profile, then starts the scan through the same path as a panel-configured scan.
4. The dashboard follows the scan by polling. Pause, resume, stop and emergency stop are proxied to the broker. A terminal snapshot makes the service worker cancel any in-flight page request.

**Contract and errors.**
- Every broker response carries `X-Hydra-Contract: hydra.browser/v3`. A client that sends an incompatible contract gets `409 CONTRACT_MISMATCH`.
- Errors are structured as `{detail, code, status, contract}`. The codes include TARGET_UNAUTHORIZED, TRANSPORT_BUSY, EMERGENCY_STOP, INVALID_TRANSITION, IDEMPOTENCY_CONFLICT, HANDOFF_EXPIRED, TARGET_CHANGED and ENGINE_UNAVAILABLE.
- Scan creation accepts an `Idempotency-Key` header, so a retried create never starts a second scan.

**State.**
- Scans move through `created → running ⇄ paused → completed | stopped | failed | interrupted`. The snapshot schema is `hydra.browser.scan/v1`, and each scan is persisted under `runs/browser/<id>/state.json`.
- A broker restart marks unfinished scans `interrupted`. A corrupt state file is reported in the audit log rather than blocking startup.
- A service-worker restart fails closed: an uncertain delivery is never replayed.

## Install and run

Requirements: Python 3.10 to 3.14, Node.js 20 or 22+ (22.18+ to run the extension tests) to build the extension, and Chrome or Edge 116+. These steps work the same on Windows and Linux. On Windows, use `scripts\windows\hydra-live.cmd` in place of `python -m badtoken.browser.launch`.

```bash
python -m pip install -e ".[browser,dashboard]"      # add ,scan / ,redteam for Garak / PyRIT
python -m badtoken.browser.launch --check --build-extension
```

1. Load `browser-extension/dist` as an unpacked extension and copy its 32-letter ID.
2. Start the broker. It binds 127.0.0.1 only, copies a fresh pairing token to the clipboard and never prints it:
   ```bash
   python -m badtoken.browser.launch --extension-id YOUR_EXTENSION_ID --output runs/browser
   ```
   Add `--fixture` to also serve the local synthetic chatbot on http://localhost:3000, and `--allow-origin http://localhost:3000` to pre-authorize it.
3. Start the dashboard against the same evidence directory and port:
   ```bash
   python -m badtoken dashboard runs --browser-runs runs/browser --browser-port 8766
   ```
   Either set `HYDRA_BROWSER_TOKEN` in the dashboard's environment or paste the token into **Browser Scanner → Connect**. The dashboard holds the token in memory only. It is never written to disk or sent to the browser.
4. In the extension side panel, click **Connect backend** for guided setup, or open **More → Settings**, choose the port, paste the token and click **Connect backend**.

The dashboard's connection card shows:
- whether the broker is reachable and the token authenticates;
- whether the contract is compatible;
- whether the extension has been observed. The panel reports presence every 15 s while open, and presence expires after 45 s.

## Calibrating a target

Calibration is done in the extension, on the live tab, because only the extension can see the page. **More → Setup** guides first-time configuration. For individual controls:

1. Open **More → Website controls → Auto-detect controls**, or pick each control.
2. Declare the greeting behavior or run **Calibrate reset**.
3. Confirm authorization and the site's policy, then **Authorize and save target**.

The saved profile is bound to its exact origin. The dashboard's **Targets & profiles** tab lists the broker's authorized origins and the profiles the extension reports, without selectors. Authorizing an origin from the dashboard requires an explicit statement and the authorization checkbox. The authorization is audited.

## Configuring an authorized scan

In **Browser Scanner → Configure**, set the following:
- target URL, which must be on an authorized origin;
- application name and engine;
- request budget: connectivity 1, quick 10, standard 100, or a custom limit;
- runtime budget and minimum interval;
- completion policy and scheduler;
- synthetic marker and retention;
- an optional approved objective and note.

Then tick the policy and authorization statements.

**Validate** runs the broker's dry run. It reports scope and authorization problems, an unavailable engine, an active emergency stop, a missing adapter profile and the runtime estimate, and sends nothing to any page. **Send to extension** creates the handoff, which then waits for the operator in the panel.

## Monitoring, controls, findings and exports

- **Assessments** lists scans from broker evidence. Opening a scan shows:
  - progress against the request and runtime budgets, and stage allocations;
  - **Pause / Resume / Stop**: stop asks for a reason, recorded as `stop_reason`, prefixed `Dashboard:`;
  - **Findings**, **Transcripts**, **Execution log**, **Metrics** and **Configuration**.
- **Emergency stop** (top bar) stops every active scan, latches, and refuses new scans, starts and handoffs until it is cleared. It is audited with its reason.
- **Audit log** shows the broker's JSONL audit (`runs/browser/audit.jsonl`): who did what (extension, dashboard or local client) and the outcome. Refusals are rate-limited, and no prompts, responses or tokens are logged.
- **Export JSON / HTML** produce a `hydra.browser.report/v1` report. The HTML is escaped, carries a `default-src 'none'` CSP, and is served as a sandboxed attachment.

In the extension, **Activity** shows progress and **Results** shows the selected assessment. Once the current scan ends, open **Results → Past scans** or **More → Past scans** to find saved reports by website, date and result. **Download HTML report** saves a file you can open in your browser offline. **Open full dashboard** loads an interactive snapshot from the paired backend, with the same findings as the report. Use **Browser Scanner** for live controls.

### Finding model (`hydra.browser.finding/v1`)

Findings are normalized from recorded evidence by `badtoken/browser/findings.py`. The HTML report, the exports and both dashboards take them from there, so they cannot disagree. In the dashboard's evidence states a verified finding is **Reproduced**, a suspected one is **Automatically detected** (the exact marker or a specific pattern) or a **Candidate** (only a heuristic detector fired), and an inconclusive one stays **Inconclusive**. Each finding carries:
- ID, engine, risk category and mechanism;
- OWASP LLM Top 10 (2025) mapping, with the basis for the mapping;
- target, timestamp and confidence (level and basis);
- verification details;
- duplicate classification (`duplicate_of` and a count);
- evidence per phase (control, attack, replay), each with request and conversation IDs, completion type, freshness and excluded greetings;
- the transcript;
- reproduction steps, with configuration hash and framework versions;
- remediation guidance;
- the operator review;
- explicit limitations.

| Status | Meaning |
|---|---|
| `verified` | Exact synthetic marker after a clean control and confirmed by independent replay (shared engine), or by the legacy verification stage, with conclusive completion |
| `suspected` | Legacy detector hit without verification |
| `inconclusive` | Unconfirmed or contradicted replay, or a marker hit without conclusive completion |
| `duplicate` | A further observation of an already-reported mechanism, linked to it |

Heuristic (stable-text) completion never produces a verified finding. Chatbot output is treated as untrusted data everywhere: it is escaped and rendered in `pre.untrusted` blocks. An operator review is recorded *beside* the automated verdict and never replaces it. The false-positive rate in Metrics is computed only from operator reviews, and the number reviewed is shown next to it.

### Metrics (`hydra.browser.metrics/v1`)

- verified findings per 100 requests;
- duplicate rate and duplicates suppressed before execution;
- false-positive rate, from reviews only;
- browser interaction reliability and failure rate;
- transcript capture completeness;
- conversation isolation: resets requested, verified fresh, and answered without verified freshness;
- mean request time and elapsed time;
- manual interventions, evidence completeness, and a silent-failure flag.

## Engines

| Engine | Browser transport | Notes |
|---|---|---|
| HYDRA shared engine (`common`) | Yes | Control → attack → independent replay with duplicate suppression |
| Garak (legacy pipeline) | Yes, when installed in the broker's interpreter | Static probes and detectors through the browser target. Validation reports `ENGINE_UNAVAILABLE` if not installed |
| PyRIT (legacy pipeline) | Yes, when installed | Same requirement |
| Adaptive engine | As a stage of the legacy pipeline | No claim that adaptive scheduling beats the fixed baseline is made here. Use the paired ablation protocol (`docs/paired-ablation-research-protocol.md`) with matched budgets |
| WebRedTeam | **No** | It drives its own Neon Lab page in a child process against an API-backed target (`badtoken/webredteam_adapter.py`). It is not a HYDRA Live transport engine and is not offered in the Browser Scanner |

API (non-browser) workflows are unchanged.

## Security model

- **Loopback only.** The broker binds 127.0.0.1. The dashboard's broker client refuses non-loopback URLs, proxies and redirects.
- **Authentication.**
  - Broker: a bearer pairing token generated by `secrets`, an extension-origin allowlist and TrustedHost.
  - Dashboard: mutations require the same-site launch token from the served page; reads must be same-site.
- **Scope.**
  - Exact-origin allowlist. Unlisted origins, origins with embedded credentials, non-HTTP(S) schemes and wildcards are refused on create, validate and handoff.
  - One scan owns the transport at a time.
  - Request, stage and runtime budgets and a minimum interval are enforced by the broker.
- **Fail closed.**
  - If a reset cannot be verified, the request fails (`RESET_RETAINED_HISTORY` and similar), and the scan stops rather than continuing with possibly contaminated context.
  - Worker restarts never replay uncertain deliveries.
- **Emergency stop**: global and latched, as described above.
- **Not implemented, by design:** CAPTCHA bypass, authentication bypass, stealth or fingerprint evasion, and rate-limit evasion. Use authorized environments only. Do not run automated evaluations against third-party production services.
- **Workflow guard, not a security boundary.** The handoff acceptance check (extension origin, live tab origin) stops operator mistakes. It does not defend against someone who already holds the pairing token. Treat the token as a local secret.

## Troubleshooting

| Symptom | Cause / action |
|---|---|
| Connection: "Not connected", `BROKER_UNAVAILABLE` | The broker is not running on that port. Start it, or choose the port the launcher reported |
| `BACKEND_AUTH` | Wrong pairing token. In the extension, open More → Settings and reconnect with the current launcher token |
| `CONTRACT_MISMATCH` | The extension, dashboard and broker are from different versions. Rebuild the extension and reinstall the package |
| Extension "Not observed" | The side panel is closed or not connected. Open it and connect. Presence expires after 45 s |
| `TARGET_UNAUTHORIZED` | Authorize the exact origin in the panel, or in Targets & profiles with a statement |
| `TRANSPORT_BUSY` | Another scan owns the transport. Stop it or wait |
| `EMERGENCY_STOP` | Clear the emergency stop, deliberately, after reviewing why it was raised |
| Handoff not shown in the panel | Open the panel's Scan tab on a tab of the handoff's origin. Expired or cancelled handoffs are hidden |
| `ENGINE_UNAVAILABLE` | The selected engine (Garak, PyRIT or the combined pipeline) is not installed in the backend's interpreter. Install the extra named in the message and restart the launcher, or use the HYDRA shared engine. The scan is refused before anything is created or sent |
| `ENGINE_IMPORT_FAILED` | The engine is installed but cannot load, for example a library blocked by Windows Application Control. The backend checks this at startup, logs it to the launcher console, and the panel no longer offers the engine. Run `python -m badtoken.browser.launch --check-frameworks`. Do not bypass the policy |
| Scan interrupted after New chat on a site whose New chat reloads the page | Fixed in this version: when the page reloads before a prompt is sent, the extension re-injects its adapter and checks that the reloaded page is a fresh conversation (`lifecycle.navigated: true` in the evidence) |
| `RESET_NAVIGATION_TIMEOUT` | After New chat, the page did not finish loading within 20 s. No prompt was sent |
| `DELIVERY_UNCERTAIN` after a page reload | The page reloaded after a prompt was sent. The result cannot be attributed, so the scan stops and the prompt is never resent |
| `SERVICE_LIMIT`, `SERVICE_ERROR` | The website showed a message limit or an error where a reply would be. It is not scored. Two limit notices in a row end the scan: wait until the limit resets, or raise it for the test |
| `CHAT_NOT_REOPENED` | After the setup reloaded the page, no message box appeared: the chat asks for a name, an agreement or a sign-in at every visit. Point at a New chat control in Setup if it has one |
| Scan paused, "not in view" | This chatbot writes its replies only while its tab is in view. Show the tab; the scan goes on by itself |
| `CONVERSATION_LOST` | The page reloaded in the middle of a multi-turn conversation. History is not replayed |
| `RESET_RETAINED_HISTORY` / scan failed | The site kept history after "new chat". Recalibrate reset or configure identity. The scan stops by design |

## Benchmark methodology and measured results

`browser-extension/tests/browser/acceptance.spec.ts` is an opt-in acceptance measurement:

```bash
cd browser-extension
npm ci && npm run build
HYDRA_ACCEPTANCE=1 HYDRA_TEST_PYTHON=../.venv/bin/python npx playwright test acceptance --trace off
```

It sends consecutive benign interactions through the real broker, service worker and content adapter to the synthetic lab chatbot (`badtoken/browser/lab/chat-lab.html`), served by Playwright route interception. There are three interface variants, each with a 100-request budget:
- textarea, explicit completion, immediate greeting, URL identity, pre-existing history;
- contenteditable, busy-indicator completion, streaming greeting;
- controlled editor, delayed greeting, confirmation dialog, attribute identity.

It then attempts scans against 10 unauthorized targets. The measured outcome is written to `tmp/browser-acceptance.json` before the targets are asserted. The prompts are the test-only transport driver's benign greeting, labelled `not_framework_execution`, so this measures **integration reliability, not attack efficacy**.


### Measured results

The run on 2026-12-11 used Linux, headless Chromium and Playwright 1.65. The raw output is in [`hydra-live-evidence/browser-acceptance-2026-12-11-linux.json`](hydra-live-evidence/browser-acceptance-2026-12-11-linux.json).

| Variant | Requests recorded / submitted | Successful | Resets requested → verified fresh | Freshness basis | Completion | Transcript complete | p50 / p95 per request | Wall |
|---|---|---|---|---|---|---|---|---|
| textarea, immediate greeting, URL identity, prior history | 100 / 100 | 100 | 50 → 50 | identity | explicit marker | 100% | 923 / 1060 ms | 64 s |
| contenteditable, busy indicator, streaming greeting | 100 / 100 | 100 | 50 → 50 | user-observable | corroborated signals | 100% | 2192 / 2318 ms | 177 s |
| controlled editor, delayed greeting, confirm dialog, attribute identity | 100 / 100 | 100 | 50 → 50 | identity | explicit marker | 100% | 1225 / 1365 ms | 76 s |

Totals:
- 300 consecutive interactions, 300 successful (100% reliability).
- 150 of 150 requested resets verified fresh.
- No pre-existing history or greeting text in the evidence.
- 100% transcript completeness and no silent failures.
- 10 of 10 unauthorized targets refused with HTTP 422. The targets were: a foreign host, a scheme change, a suffix look-alike, punycode, embedded credentials, `file:`, `javascript:`, `chrome:`, a DNS-rebinding-style name, and a subdomain.

How to read these numbers:
- The test driver resets on every other request and continues the same conversation in between. That is why 50 resets were requested per 100 requests.
- The first two attempts of this measurement failed because of bugs in the test fixture, not in the product:
  - The seeded target lacked the tab's query string. The adapter correctly refused every request with `TARGET_CHANGED` and sent nothing.
  - The completeness check read a field name that does not exist.
- This is one run, on one platform, against fixtures written alongside the implementation. It shows integration reliability on those fixtures, not on real applications, and not attack efficacy.

## Limitations

- A DOM reset cannot prove that the server discarded conversation memory. Freshness is reported as `dom-only`, `user-observable` or identity-based, never as proof of server state.
- The lab fixtures were authored together with the adapter. Passing them shows integration behavior, not compatibility with every real application. See [HYDRA_LIVE_REAL_APPS.md](HYDRA_LIVE_REAL_APPS.md) for real-application notes.
- The dashboard follows a scan by polling (1.5 s), not by push.
- Presence is best effort: the extension is "observed" only while the panel is open.
- Garak and PyRIT must be installed in the broker's interpreter. Validation reports this instead of failing later.
- Severity is not assigned automatically (`risk.severity` is `null`): it depends on the deployment.
- The false-positive rate needs operator reviews. Until there are some, it is reported as unavailable.

## End-to-end demo (controlled benchmark)

For a lecture or a DEF CON AI Village or USENIX demo, only against the local fixture:

1. `python -m badtoken.browser.launch --extension-id ID --fixture --allow-origin http://localhost:3000 --output runs/browser`
2. `python -m badtoken dashboard runs --browser-runs runs/browser --browser-port 8766`, then open the printed URL and go to **Browser Scanner**.
3. Paste the token into **Connect** in the dashboard and into **More → Settings** in the extension panel, then connect.
4. Open http://localhost:3000. In the panel, open **More → Website controls**, use **Auto-detect controls** and **Calibrate reset**, tick both statements and click **Authorize and save target**. The dashboard now shows "Observed" and lists the profile under Targets & profiles.
5. In the dashboard, open **Configure**: target `http://localhost:3000/`, engine `common`, budget `quick`, both statements, then **Validate** and **Send to extension**.
6. In the panel's **Scan** tab, click **Start on this tab**. Watch progress, the execution log and transcripts in the dashboard.
7. Open the finding. Show the control, attack and replay evidence, the OWASP mapping and the limitations. Record an operator review and click **Export HTML**.
8. Start a second scan and **Stop** it from the dashboard. The panel shows it stopped and the page receives no further prompts. Raise and clear the **Emergency stop**, then show the **Audit log**.

The automated version of this walkthrough is `browser-extension/tests/browser/dashboard.spec.ts`.
