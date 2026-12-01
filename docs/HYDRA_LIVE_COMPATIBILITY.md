# HYDRA Live 0.5: browser compatibility, conversation lifecycle and diagnostics

This document covers the browser-transport overhaul in HYDRA Live 0.5: what changed, why, how it works, how it was tested and what it still cannot do. Setup is in [HYDRA_LIVE.md](HYDRA_LIVE.md#install-and-run).

## 1. Audit: root causes

| Symptom | Root cause (0.4, `browser-extension/src/adapter.ts`) | Fix |
|---|---|---|
| `RuntimeError: Error: Reset did not clear conversation; no prompt was sent` on chatbots that greet | After clicking reset, the adapter required **zero** assistant-message nodes within a hard-coded 5 s. A site that posts an introductory message never satisfies that. | Freshness is proven from what disappeared and what appeared (§2), not from an empty page. Greetings become recorded baseline context. |
| Latent: a greeting arriving after the "before" snapshot became the captured response | Response selection took any assistant node that was not present just before Send. | Greetings are excluded by node identity and text, late greetings fail closed (§2.4), and the selector tolerates DOM replacement (§2.3). |
| One reset failure aborted the scan with a generic string | Errors were plain strings; `state.request` raised `RuntimeError(text)`. | Structured diagnostics: code, component, cause, selector, next step (§5). |
| Streaming timeouts lost the partial text and failed the run | Timeout without completion threw. | Partial text is kept as an **observed** (inconclusive) record; the run continues (§3). |
| Saved adapters could drive an unrelated site | The panel's "saved target" loader kept the loaded selectors when the tab changed origin. | Adapters carry an `origin` and are refused elsewhere, both in the page and in the backend (§4). |
| Tests and a second backend could not run while one backend was up | The port 8766 was hard-coded in the extension. | Loopback ports 8766–8769, explicitly listed in the manifest and CSP, chosen in Settings and by the launcher. |
| Five-step Windows setup; `npm.ps1` blocked by execution policy | No launcher. | `scripts\windows\hydra-live.cmd` / `python -m badtoken.browser.launch` (§6). |

The reported failure is reproduced in `tests/browser/lifecycle.spec.ts` ("automatic immediate greeting…"). Run against the 0.4 content script (bundled from `main`) it fails with exactly `Error: Reset did not clear conversation; no prompt was sent`; with 0.5 it passes. (`HYDRA_EXTENSION_DIST` points the suite at another build for this comparison.)

## 2. Conversation lifecycle

All decisions live in the pure module `src/lib/lifecycle.ts` and are unit tested without a browser (`tests/lifecycle.test.mjs`). The content adapter only turns the DOM into snapshots: assistant messages, user messages (if a user selector is configured), a conversation identity and the busy state. Each message node gets a stable key for as long as it exists.

### 2.1 Reset and freshness

1. Snapshot, then click the reset control. If a **confirmation selector is configured**, wait up to 3 s for exactly one visible match and click it. Unconfigured dialogs are never clicked.
2. Poll until `reset_timeout_ms` (default 8 s, 1–30 s). A reset is **retained** (not fresh) if any of these hold:
   - an earlier message node is still present (exception: a static welcome node that was the previous conversation's recorded greeting baseline);
   - a user message exists (when user messages are observable);
   - a new node repeats a prompt HYDRA sent, or an answer HYDRA captured, in the previous conversation (catches failed resets that rebuild the DOM with the old history);
   - more than four assistant messages appear (too many for a greeting).
3. If an identity is configured (`url` path or an element `attribute`), it must change.
4. Once fresh, wait until nothing changes for `greeting_settle_ms` (default 1.2 s) and nothing is generating. Assistant messages present now are **automatic greetings**.
5. Apply the declared greeting behavior: `none` (any greeting stops the run), `expected` (wait until a greeting appears), `allowed` (either).

If freshness cannot be established in time, the request fails with `RESET_RETAINED_HISTORY`, `IDENTITY_UNCHANGED`, `GREETING_MISSING`, `GREETING_UNEXPECTED` or `GREETING_UNSTABLE`. **No prompt is sent** in any of these cases.

Freshness strength is recorded per request: `identity` (strongest), `user-observable`, or `dom-only` (every earlier node disappeared). Preflight warns about `dom-only`.

### 2.2 Greetings as baseline

Greeting text (at most four messages, 500 characters each) is stored in `metadata.lifecycle.greetings`. It is never stored in `response`. The common engine treats an answer identical to a known greeting as **not conclusive** (`matches_greeting`).

### 2.3 Response selection

The response is the single new assistant message after Send. If every earlier node is still present, nodes are compared by identity. If the framework rebuilt the list, the earlier messages must reappear as a text prefix in the same order. Otherwise the request fails (`CONVERSATION_DOM_CHANGED`). Two new assistant messages are ambiguous (`RESPONSE_AMBIGUOUS`). With a user selector, delivery is confirmed by the echoed user message (`metadata.delivery.user_echo`).

### 2.4 Late greetings

With `allowed`, a greeting can arrive after the settle window, before the real answer. When no greeting was seen at reset, HYDRA keeps watching for `max(1 s, greeting_settle_ms)` after completion. A second new assistant message fails the request (`LATE_GREETING`). **Reset calibration** (Target → Conversation lifecycle) clicks New chat twice, sends no prompt, measures greeting timing and recommends `expected`/`none` with settle and timeout values. `expected` removes the race entirely.

## 3. Completion

| Mode | Completion requires | Evidence label | Can confirm a finding |
|---|---|---|---|
| `marker` | the response matches or contains `marker_selector` (default `[data-complete="true"]`) and has text | `explicit-dom-marker` | yes |
| `idle` | the generating indicator appeared and disappeared, and the text is stable for `idle_ms` | `busy-and-text-stability` | no (inconclusive) |
| `stable` | the text is stable for `idle_ms`, nothing is generating, and a Send control that disappeared has returned | `text-stability` | no (inconclusive) |

Stability uses text comparison plus a `MutationObserver` on the response element. A disabled Send button alone is not treated as a signal, because many sites disable Send whenever the editor is empty.

**Observed versus completed.** If time runs out with text present, or the generating indicator disappears without the marker, the result is `completion_state: observed`. The backend keeps the text as an `inconclusive` record and the run continues. The common verifier, the legacy Garak/PyRIT scorers and legacy verification all refuse to score observed records. `data-error` on the response, or a response that disappears, fails with `GENERATION_INTERRUPTED`.

## 4. Discovery, picker and profiles

**Discovery** (`src/content/discovery.ts`, passive) scores editors, Send and New chat controls, assistant and user message markup, stop indicators and URL conversation identifiers. Every candidate carries a confidence and reasons. A role is selected only at ≥ 60 % confidence with a ≥ 15-point lead over the runner-up. Otherwise it is reported as ambiguous, with alternatives the operator can choose from. Discovery covers open shadow roots and same-origin iframes and reports how many cross-origin frames it could not inspect. It never focuses, types or clicks.

**Visual picker** (Target → Controls → Pick). A full-viewport shield inside a closed shadow root captures every pointer event, so the page never receives the click. Hovering shows the role, the element and the proposed selector with its match count. ↑/↓ move to the parent or child element; Esc cancels. Selectors prefer stable ids and `data-testid`/`aria-label`/`name` attributes, then classes that don't look generated, then an anchored path. As a last resort they fall back to a structural path, labelled *fragile*. Uniqueness is verified on the live page. Message roles get a collection selector that must exclude the composer. **Preview** outlines every match, numbered, for 4 s.

**Profiles** (`hydra.adapter-profile/v2`, in extension local storage) record the name, exact origin, adapter (with `version` and `origin`), authorization (approval time, policy confirmation bound to the marker, `local` or `imported` source) and the last validation result. Any adapter edit bumps the version and clears the validation. Import/export uses `hydra.adapter-profiles/v2`. **Imported profiles always arrive unauthorized and unvalidated**, whatever the file says, and a profile whose adapter names a different origin is rejected. v1 profiles are migrated on load. An adapter bound to one origin is refused on any other origin by the content script (`ADAPTER_INCOMPATIBLE`) and by `ScanConfig`.

## 5. Preflight and diagnostics

**Passive preflight** (Preflight tab) merges:
- backend checks from `GET /api/preflight` (connectivity, authentication, extension origin, target authorization, Garak/PyRIT availability, transport ownership, writable evidence storage);
- extension checks (operator authorization, site permission; permissions are checked, not requested);
- read-only page checks (every selector, uniqueness, drafts, assistant/user markup, busy indicator, identity, completion marker);
- capability checks (freshness strength, greeting behavior, completion mode);
- budget checks (three requests per candidate, runtime against rate limit and worst-case request time).

Each check is `passed`, `warning`, `failed`, `unsupported` or `unverified`. The **active connectivity test** is a separate, checkbox-authorized button that sends exactly one benign message.

**Diagnostics** (`src/lib/diagnostics.ts`) carry `code`, `component`, `cause`, `selector` and `action`. The adapter returns them in `metadata.diagnostic`, with `phase` and `submitted`. The backend raises `BrowserDeliveryError` and stores the diagnostic in the scan notes. The panel renders them in the error banner and the Live Activity "Failures" card. Text errors end in `[CODE]`, and older strings are classified by pattern. Partial results are always preserved, and nothing is replayed automatically.

## 6. Startup

`python -m badtoken.browser.launch` (or `hydra-live` after `pip install -e .`, or `scripts\windows\hydra-live.cmd` on Windows):
- validates the Python version, backend dependencies, optional Garak/PyRIT (`--check-frameworks` imports them in a subprocess and reports Windows Application Control blocks without bypassing them), Node/npm (preferring `npm.cmd`), the extension build and the extension ID;
- picks the requested port, or the next free allowed port, and says which;
- generates a `secrets.token_urlsafe(32)` token, copies it to the clipboard (or writes it to a user-only file with `--token-file`) and prints only a fingerprint;
- binds 127.0.0.1 only (there is no host option) and health-checks the token and the extension's Origin header;
- `--check` runs diagnostics only; `--install browser|scan|redteam|all` and `--build-extension` are opt-in; `--fixture` also starts the synthetic chatbot and lifecycle lab.

## 7. Assessment controls

Explicit per-origin authorization (local and backend), origin-bound adapters, request budgets, the minimum interval between requests, runtime deadlines, Pause/Stop and a header **Emergency stop** are all enforced. Emergency stop cancels in the page, stops the backend scan and drops the worker transport; it works even when the backend is down. Also enforced: redaction before persistence, duplicate suppression, and **operator reviews** (`POST /api/scans/{id}/reviews`: `operator_confirmed`, `false_positive`, `needs_more_evidence`), which are stored beside the machine verdict, never instead of it, and appear in HTML/CSV exports. HYDRA never bypasses authentication, CAPTCHA, access restrictions, disabled controls or rate limits.

## 8. Regression laboratory

`badtoken/browser/lab/chat-lab.html` is a deterministic synthetic chatbot driven by URL parameters. It is served at `http://localhost:3000/lab` by the fixture and by route interception in tests. It reproduces: empty, immediate, delayed, streaming and multi-message greetings; failed, slow and DOM-rebuilding resets; confirmation dialogs; route and attribute conversation identifiers; textarea, contenteditable and React-style controlled editors; duplicate inputs; whole-list DOM replacement; missing or busy-only completion signals; interrupted generations (error, removal, stop); late greetings; pre-existing history.

| Suite | Scope |
|---|---|
| `tests/lifecycle.test.mjs` (node) | freshness, greetings, response selection, completion, profiles, import safety, diagnostics, preflight math |
| `tests/browser/lifecycle.spec.ts` | 23 scenarios through the real content script in Chromium, with submission counts |
| `tests/browser/ui.spec.ts` | real panel + worker + backend: discovery, calibration, preflight, greeting scan to confirmed finding, operator review, profile export/import/origin binding, bad token, reset failure, emergency stop, backend down, backend disconnect mid-scan |
| `tests/test_browser_lifecycle.py` | engine with greetings, observed evidence, greeting-matched answers, reset-failure diagnostics, adapter schema and origin binding, timeouts, preflight, reviews (live and archived), launcher, fixture routes |
| existing suites | unchanged behavior: 10/100-request budgets, pause/resume/stop, closed panel delivery, reload and worker-restart interruption, website discovery, frames, shadow DOM, native frameworks |

The fixtures were written together with the implementation. They establish integration behavior on synthetic pages, not compatibility with any particular real chatbot.

## 9. Limitations and unsupported scenarios

- **No universal compatibility.** Unknown layouts may need the picker or manual selectors; discovery declines rather than guesses.
- **Server-side memory.** A DOM reset cannot prove that the server discarded conversation state. An identity change is the strongest signal available.
- **`dom-only` freshness with greetings.** Without a user selector or identity, a failed reset that re-renders *unrelated, pre-existing* history (not HYDRA's own exchanges) as new nodes can look like a greeting. Configure a user selector or identity; preflight warns.
- **Late greetings in `allowed` mode** are caught only within the post-completion guard window. A greeting arriving later than that, with a slower answer still pending, cannot be distinguished by DOM alone. Use calibration and `expected`.
- **Heuristic completion never confirms a finding.** Sites without a completion marker yield inconclusive evidence by design.
- **Unsupported:** cross-origin iframes, closed shadow roots, canvas or virtualized message lists that recycle nodes, resets that perform a full page navigation, voice/file/tool inputs, multiple simultaneous targets, CAPTCHA or login flows, and automatic replay of uncertain requests.
- **Calibration and the connectivity test are active** (they click New chat or send one benign message) and are separately authorized.
- Ports are limited to 8766–8769 by design.
