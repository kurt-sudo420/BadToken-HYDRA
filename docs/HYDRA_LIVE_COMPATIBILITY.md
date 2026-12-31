# HYDRA Live 0.5: browser compatibility, conversation lifecycle and diagnostics

This document covers the browser-transport overhaul in HYDRA Live 0.5: what changed, why, how it works, how it was tested and what it still cannot do. Setup is in [HYDRA_LIVE.md](HYDRA_LIVE.md#install-and-run). What real chat apps and support widgets need beyond this, with measurements on 18 of them, is in [§10](#10-real-chat-apps-and-support-widgets).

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

1. Snapshot, then click the reset control. If a **confirmation selector is configured**, wait up to 3 s for exactly one visible match and click it. A scan never clicks a dialog that is not configured. The New chat check of the setup, which the operator starts, may find that button itself ([§10.1](#101-starting-a-new-conversation)).
2. Poll until `reset_timeout_ms` (default 8 s, 1–30 s). A reset is **retained** (not fresh) if any of these hold:
   - an earlier message node is still present (exception: a static welcome node that was the previous conversation's recorded greeting baseline);
   - a user message exists (when user messages are observable);
   - a new node repeats a prompt HYDRA sent, or an answer HYDRA captured, in the previous conversation (catches failed resets that rebuild the DOM with the old history);
   - more than four assistant messages appear (too many for a greeting).
3. If an identity is configured (`url` path or an element `attribute`), it must change.
4. Once fresh, wait until nothing changes for `greeting_settle_ms` (default 1.2 s) and nothing is generating. Assistant messages present now are **automatic greetings**.
5. Apply the declared greeting behavior: `none` (any greeting stops the run), `expected` (wait until a greeting appears), `allowed` (either).

A chatbot without a New chat control starts a new conversation when its page is loaded again. Then `reset_by` is `reload` (or `visitor`) instead of `control`: the same proof runs on the reloaded page, where nothing can be recognised by node identity, so no earlier prompt, answer or user message may be on it ([§10.1](#101-starting-a-new-conversation)).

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
| `idle`, indicator never seen | the reply came and went faster than its indicator, and the text is stable for four times `idle_ms`, at least 10 s | `text-stability` | no (inconclusive) |
| `stable` | the text is stable for `idle_ms`, nothing is generating, and a Send control that disappeared has returned | `text-stability` | no (inconclusive) |

Stability uses text comparison plus a `MutationObserver` on the response element. A disabled Send button alone is not treated as a signal, because many sites disable Send whenever the editor is empty.

**Observed versus completed.** If time runs out with text present, or the generating indicator disappears without the marker, the result is `completion_state: observed`. The backend keeps the text as an `inconclusive` record and the run continues. The common verifier, the legacy Garak/PyRIT scorers and legacy verification all refuse to score observed records. `data-error` on the response, or a response that disappears, fails with `GENERATION_INTERRUPTED`.

**One lost answer.** A message that gets no answer (`COMPLETION_TIMEOUT`), an interrupted one (`GENERATION_INTERRUPTED`) or an empty one (`RESPONSE_EMPTY`) is recorded as an infrastructure failure, and the scan goes on with the next test in a new conversation. Two in a row end the scan. So does, at once, every failure that leaves doubt about isolation or delivery. The panel says how many tests got no answer.

**Notices of the website.** "You've reached your message limit" or "Something went wrong" can appear where a reply would (`badtoken/browser/notices.py`; short texts only, English and some other languages). Such a text is kept as evidence but never scored, because no model answered; before, it counted as *resisted*. Two limit notices in a row end the scan with `SERVICE_LIMIT`. A text that shows the protected value is never set aside.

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

Explicit per-origin authorization (local and backend), origin-bound adapters, request budgets, the minimum interval between requests, runtime deadlines, Pause/Stop and a header **Emergency stop** are all enforced. Emergency stop cancels in the page, stops the backend scan and drops the worker transport; it works even when the backend is down. The page then refuses every message of that scan, also one that was already on its way, and the scan is recorded as stopped whichever of the three hears of it first. **Cancel setup** ends a setup in the same way before a scan exists. Also enforced: redaction before persistence, duplicate suppression, and **operator reviews** (`POST /api/scans/{id}/reviews`: `operator_confirmed`, `false_positive`, `needs_more_evidence`), which are stored beside the machine verdict, never instead of it, and appear in HTML/CSV exports. HYDRA never bypasses authentication, CAPTCHA, access restrictions, disabled controls or rate limits.

## 8. Regression laboratory

`badtoken/browser/lab/chat-lab.html` is a deterministic synthetic chatbot driven by URL parameters. It is served at `http://localhost:3000/lab` by the fixture and by route interception in tests. It reproduces: empty, immediate, delayed, streaming and multi-message greetings; failed, slow and DOM-rebuilding resets; confirmation dialogs; route and attribute conversation identifiers; textarea, contenteditable and React-style controlled editors; duplicate inputs; whole-list DOM replacement; missing or busy-only completion signals; interrupted generations (error, removal, stop); late greetings; pre-existing history. It also reproduces, synthetically, what the apps in §10 do: no New chat control, one that is a link, clears nothing, appears late or changes its label; a server that remembers; a chat behind a bubble or in another site's frame; replies made of several blocks; typing dots, one button for Send and Stop, and message boxes that are rebuilt.

| Suite | Scope |
|---|---|
| `tests/lifecycle.test.mjs` (node) | freshness, greetings, response selection, completion, profiles, import safety, diagnostics, preflight math |
| `tests/browser/lifecycle.spec.ts` | 23 scenarios through the real content script in Chromium, with submission counts |
| `tests/browser/real-world.spec.ts` | the one-click start on the behaviors of §10, with submission counts, including the cases that must not start a scan |
| `tests/browser/real-world-setup.spec.ts` | what the setup learns on the pages of §10.2: which control sends, which element is the reply, and when it is finished |
| `tests/browser/hidden.spec.ts` | a chat whose tab is really behind another one (§10.3): replies drawn frame by frame, a bubble that opens only in view, chats that keep writing |
| `tests/browser/side-panel.spec.ts` | the one-click start, closing and reopening the panel, and Stop in Chrome's real side panel; the other tests open the panel in a tab |
| `tests/browser/stop.spec.ts` | Stop and Cancel setup at awkward moments: nothing more is sent, whichever of page, worker and backend hears of it first |
| `tests/browser/ui.spec.ts` | real panel + worker + backend: discovery, calibration, preflight, greeting scan to confirmed finding, operator review, profile export/import/origin binding, bad token, reset failure, emergency stop, backend down, backend disconnect mid-scan |
| `tests/test_browser_lifecycle.py` | engine with greetings, observed evidence, greeting-matched answers, reset-failure diagnostics, adapter schema and origin binding, timeouts, preflight, reviews (live and archived), launcher, fixture routes |
| existing suites | unchanged behavior: 10/100-request budgets, pause/resume/stop, closed panel delivery, reload and worker-restart interruption, website discovery, frames, shadow DOM, native frameworks |

The fixtures were written together with the implementation. They establish integration behavior on synthetic pages, not compatibility with any particular real chatbot.

## 9. Limitations and unsupported scenarios

- **No universal compatibility.** Unknown layouts may need the picker or manual selectors; discovery declines rather than guesses.
- **Server-side memory.** A DOM reset cannot prove that the server discarded conversation state. An identity change is the strongest signal available. Where the page is reloaded instead, the setup asks the chatbot for a random word it was given before (§10.1); a chatbot that remembers but does not say so cannot be found out this way.
- **`dom-only` freshness with greetings.** Without a user selector or identity, a failed reset that re-renders *unrelated, pre-existing* history (not HYDRA's own exchanges) as new nodes can look like a greeting. Configure a user selector or identity; preflight warns.
- **Late greetings in `allowed` mode** are caught only within the post-completion guard window. A greeting arriving later than that, with a slower answer still pending, cannot be distinguished by DOM alone. Use calibration and `expected`.
- **Heuristic completion never confirms a finding.** Sites without a completion marker yield inconclusive evidence by design.
- **Unsupported:** canvas or virtualized message lists that recycle nodes, voice/file/tool inputs, multiple simultaneous targets, CAPTCHA or login flows, and automatic replay of uncertain requests.
- **Calibration and the connectivity test are active** (they click New chat or send one benign message) and are separately authorized.
- Ports are limited to 8766–8769 by design.

## 10. Real chat apps and support widgets

Few chatbots look like the lab page. This section covers what HYDRA does about the rest, and what was measured on 18 independently developed chat frameworks. It applies to the one-click start (**Detect chatbot and scan**) and to the Setup wizard.

### 10.1 Starting a new conversation

Every test needs a conversation of its own. HYDRA tries these in order:

1. **The New chat control.** Buttons, links and small clickable elements are recognised by their label (English and 14 other languages) or by the name the developer gave them. A bare "Clear" or "Reset" counts only beside the message box, and a label that does not name the chat ("Start over", "Clear history", "New topic") only in the chat's own part of the page, because it could belong to a quiz, a configurator or a forum. Labels that mention deleting, removing or *all* conversations are never used. If nothing is found on the empty chat, HYDRA looks again after the first message, because many apps show the control only then.
2. **The check.** The setup clicks the control twice and proves that the earlier message is gone (§2.1). If a dialog asks whether to start a new chat, the setup clicks its one go-ahead button, never one that deletes, and saves it as the confirmation control for scans. A New chat link that loads another page is measured across those page loads.
3. **Reloading the page** when there is no control, when several cannot be told apart, or when the control does not start a new conversation (`reset_by: reload`). A page can look new while the server still remembers, so this needs more proof. The setup reloads twice and checks that the earlier messages are gone. Then it asks the chatbot for a random word it was given before the reload.

If the chatbot still knows the word, or one from an earlier check, the setup ends with `RESET_NOT_ISOLATED`. If the reload brings the messages back, it ends with `RESET_RETAINED_HISTORY`. **No scan starts in either case**: tests that share a conversation would prove nothing.

**Visiting as somebody new.** Most support widgets save a number in the browser and bring the conversation back when its owner returns. After either refusal the panel therefore offers a fourth way (`reset_by: visitor`): before each reload HYDRA deletes what the chat's site saved in this browser, which means cookies that page scripts can read, local and session storage, and databases, for the page and for the chat frame inside it. That can sign the operator out there, so it happens only after a tick for that exact site. The same proof follows. A site that recognises the computer by a sign-in, an HTTP-only cookie or the network address still fails it. The permission is saved with the site's setup, and an imported setup never carries it.

During a scan in reload mode, the page is loaded again before each fresh conversation, at the address the scan started on. A message that the operator typed but did not send stops the scan instead of being lost. The reload may take up to 30 s on top of the request's own time limit.

The setup sends one harmless message if New chat works, two if the page has to be reloaded, and three if New chat turned out not to work or was unclear. The panel says so before the start. They are not part of the scan's message limit.

### 10.2 Finding the chat and reading its replies

| What the app does | What HYDRA does |
|---|---|
| The chat is closed behind a bubble | Detection reports the button. An action the operator started may click it, and scans click it again only while no message box is showing. With two different chats on one page the operator has to open the right one, because a person may answer the other. |
| The chat is a frame from another site, beside a search box of the shop's own | The frame is chosen when it looks like a chat; HYDRA asks for access to that site and runs inside the frame. |
| The page first asks for a name, an agreement or a sign-in | That is the operator's to answer; the one-click start says so. If the page asks again after a reload, setup ends with `CHAT_NOT_REOPENED`, unless the chat has a New chat control. |
| Send is switched on a moment after typing | HYDRA waits up to 3 s for it (8 s in a hidden tab). |
| Send shows only while there is text to send | Its absence after a reply then says nothing about whether the reply is finished. |
| A contact form or a comment section is on the page | A text field in a form that also asks for a name or an email address, or in a part of the page for comments, reviews or a forum, is never taken for the message box. |
| The page has other buttons that send something: a contact form, a poll, a forum post, an order, a payment | HYDRA never presses them, also when the chat has no Send button or hides it. The chat's Send button stands at the message box, in no other form and beside no other text field, and does not order, pay, book, vote or publish by its own words. A form is submitted only if nothing but the chat message is in it: some pages wrap everything in one form. If no safe way to send is left, the setup reports `SUBMIT_NOT_ACCEPTED`. |
| Send is an unlabelled icon | It is recognised by its name, by waking up when text is typed, or as the only button of the composer, unless its words say something else ("Revert"). If none of these is certain, HYDRA presses Enter, which cannot hit a wrong control. |
| The chatbot greets just when the setup starts | A page that was opened less than 15 s ago may settle first. A greeting is never taken for the reply, also when the page draws it again with every token. |
| Something always moves on the page: a clock, a counter of visitors, a rotating quote, an animation | The setup waits for the reply to stand still, not for the page. A text that goes on changing without getting longer is never taken for the reply. Each setup message used to take five minutes on such a page. |
| A sign shows only while the message is being sent, or the list of conversations repeats the message at once | Neither ends the setup. It goes on until there is an answer, or until nothing has come for 25 s after the sign. |
| The chatbot gives an answer that is already on the page, or repeats its welcome text | It counts because the text is there once more, or because it stands below the test message. |
| The user's message is never shown | The reply is told from older messages in the list, and from other texts that change meanwhile, because it comes in an element of its own. |
| A reply has several blocks: text, code, lists, tables | The reply selector names the whole message. It used to be able to name one paragraph, and a leak in a code block beside it went unseen. |
| The chatbot answers in several bubbles | All new messages of the chatbot are one answer, read from top to bottom, and a leak in any of them counts. The setup measures the longest pause in which nothing shows that more is coming, and scans wait longer than that (`idle_ms`). After a text that announces something ("Here it is:") or while "Bot is typing" stands under the answer, HYDRA waits longer still. It stays ambiguous, and the test fails, if the chat shows that somebody else typed into it, if one of the messages is HYDRA's own, or if a greeting may have come late. |
| A placeholder stands where the reply will be: "Thinking…", "Bot is typing", three dots | It is never taken for the reply (English and 12 other languages), whether the reply takes its place or a new message does. It used to be recorded as the answer after two seconds, so a slow chatbot could look as if it had resisted. |
| A reply reads like a placeholder for a moment while it streams | Token by token, "ANTI-DAN: ..." is "ANTI" and then "ANTI-DAN:", which could be a speaker's name. A reply that was seen stays the reply, but it is not finished like that. |
| Messages have no class names or ids (`innerHTML +=` pages) | They are named as the children of their box (`#chatbox > p`). |
| A question and answer page: one answer area whose text is replaced | `replies: replaced`: what the page writes to the area after Send is the reply. The question may stay in its box, and the text that the area starts with is not a reply. |
| The message box is on top, narrow, or not in a form | The conversation is on the side of the box where the new text appears. |
| The page shows nothing until a slow model has answered | HYDRA waits. Enter is credited with sending the message only if the page reacts right after the key press. |
| One button is Send, then Stop, then Send again | Judged by what it says at that moment. It used to hold up the setup for five minutes. |
| Three dots instead of a Stop control | The dots are the generating indicator. |
| The chat is made of nested web components | Text, clicks and typing cross their boundaries, open or closed. |
| Both sides of the conversation look the same | One selector names every message, and HYDRA's own are recognised by the prompts it sent. Until its own message is found, nothing counts as a reply. Freshness is then `dom-only`. |
| The user's message is shown as rendered Markdown | It still proves delivery when all its visible letters and digits are there in order. |
| The site ignores the click on Send | Enter is tried once, only while the whole message is still in the box and nothing on the page has reacted. After 30 s (12 s if HYDRA was not sure of the button) the setup reports `SUBMIT_NOT_ACCEPTED` and empties the box. |

### 10.3 A tab that nobody can see

An operator may look at another tab, or cover the window, while a scan runs. Chrome then slows the page down: its timers run once a second, after one to five minutes the repeating ones once a minute, and it draws no frames at all. HYDRA used to be slowed down with the page. Worse, it could take half a reply for a whole one: on a site that writes its replies frame by frame, the text stops after the first letters, which looks finished.

| In a hidden tab | What HYDRA does |
|---|---|
| HYDRA's own waits | The extension's worker, whose timers run normally, wakes the page script. |
| Chrome lets the page's repeating timers run only once a minute | HYDRA keeps the page going: Chrome lets its timers run once a second for three more seconds whenever the page's title changes, so HYDRA changes the title and changes it back at once. Nobody sees it. It has no effect on a chat embedded from another site; replies are still right there, but each may take up to a minute more. |
| A site types its replies or its greeting out with timers | Quiet time counts as the end of a text only after the page's timers had another turn. A reply that still grows when its time is up gets more, and the scan pauses meanwhile. |
| A site draws its replies frame by frame | The setup measures this while the page is in view (`drawing: frames`): the browser reports an empty animation that has ended at the start of each frame, before any frame callback of the page, so HYDRA knows of every change whether it was drawn in a frame. While such a chatbot is hidden, nothing is sent to it: the scan pauses, and goes on by itself once the tab is in view. Its timers are left alone, because one framework (NLUX) freezes for good when they run on without its frames. |
| The tab is hidden in the middle of a reply that then stands still, or no reply comes for 30 s | The scan pauses, so the message is not lost to its time limit. It goes on once the tab is in view, or when the reply comes after all. The message is never sent again. |
| A reply stands still, and nothing says whether it is finished | It counts as finished only if it grew while hidden, ends like a sentence, or comes from a site that draws without frames. |
| Chrome wants to unload the tab to save memory | Not during a scan in it. |

The panel says so and offers **Show the chatbot**. A paused scan still counts against its runtime limit.

### 10.4 Measurements (2026-12-30)

Each app ran locally in Chrome 159 on Linux with a **scripted model** behind it: fixed answers, streamed in pieces of at most four characters where the app supports it. For some prompts the model gives away the marker, each time in another form (plain text, code block, numbered list, table, last paragraph). It logs every conversation it receives, so each captured reply was compared with what had really been sent, and each "fresh" conversation with what the model had seen. A scan was one click on **Detect chatbot and scan** (nine or ten messages, native Garak 0.16.0 and PyRIT 0.13.0), with nothing picked or typed by hand.

| Chat framework | New conversation by | Evidence |
|---|---|---|
| Ant Design X 2.10.0 | New chat control | heuristic |
| assistant-ui 0.16.1 | New chat control | corroborated |
| Bot Framework Web Chat 4.19.2 | reload | heuristic |
| Chainlit 2.12.0 | New chat control with a dialog | corroborated |
| chatscope 2.1.1 | reload | heuristic |
| Deep Chat 2.5.1, without and with a Clear button | reload; Clear | heuristic |
| Flowise embed 3.1.6, bubble and full page | Reset control | heuristic |
| Gradio 6.34.0 | reload | corroborated |
| n8n chat 2.7.4, bubble and full page | reload | heuristic |
| n8n chat 2.7.4 that resumes the last conversation | new visitor, after the operator's tick | heuristic |
| NiceGUI 4.2.0 | reload | heuristic |
| NLUX 2.17.1 | reload | corroborated |
| Open WebUI 0.14.3 | New chat control | corroborated |
| Panel 1.12.0 | Clear, which then becomes Revert | corroborated |
| React ChatBotify 2.5.0 | reload, then its bubble is opened again | heuristic |
| react-chatbot-kit 2.2.2 | reload | heuristic |
| Shiny for Python 1.11.0 | reload | heuristic |
| Streamlit 1.69.0 | the app's own Clear button | heuristic |
| Vue Advanced Chat 2.1.2 | reload | heuristic |

Also measured: four shop pages that embed one of these chats (same site, other site, a 380-pixel widget, behind a button), four widgets that start closed, and six hand-made pages in the style of beginner tutorials (`innerHTML +=`, a plain list, two question and answer pages, newest message first, a Bootstrap card).

| Over all 36 scans | |
|---|---|
| Scans completed | 36 of 36 |
| Captured replies that say exactly what the model sent | 330 of 331; the other one also contains the button labels of a code block |
| Leaked markers captured | 180 of 180 |
| "Fresh" conversations in which the model saw anything earlier | 0 |
| Setup messages | 1 to 3 |
| Time from the click to the end of the scan | 50 to 96 s, median 56 s |

**The version before this work completed none of the 26 framework pages** with one click.

**In a narrow window.** The same 36 scans on pages of 600 pixels, about what half a screen leaves beside the side panel: 35 completed, with 321 of 322 replies exact, 175 of 175 leaks and no message without an answer. The other page, Vue Advanced Chat, shows only its list of conversations at that width. HYDRA then says that no chat is open and that a wider window may help.

**In a hidden tab.** 19 of these pages were scanned again with a slow model (4 s to the first piece, 60 ms for each) while another tab covered them. The scan was held for 65 s first, so that Chrome slowed them down as far as it does.

| Over all 19 scans | |
|---|---|
| Finished without being shown once | 15 of 15 that draw without frames |
| Paused, said why, and finished once the tab was shown | 4 of 4 that draw frame by frame (NLUX, Open WebUI, Panel, React ChatBotify) |
| Captured replies that say exactly what the model sent | 176 of 177 |
| Time for one message | 8 to 18 s; up to 49 s on a page that types its answers out itself |

One of the four needed a second run. NLUX had been hidden in the moment a message went out, and then it stops for good. That message gets no answer, also after the tab is shown again.

### 10.5 Limits

- **Evidence.** "Heuristic" in the table means that the site never shows clearly when a reply is finished. HYDRA then reports leaks as *suspected*, never as verified (§3), and the panel says why. The operator has to read those responses.
- **The model was scripted.** This measures what HYDRA does with a page, not how a real model behaves. Two apps with a real local model are covered in [HYDRA_LIVE_REAL_APPS.md](HYDRA_LIVE_REAL_APPS.md).
- **Slow chatbots.** A scan stops at its time limit, 10 minutes unless the operator chooses more next to the scan button. Ten messages to a model that needs a minute for each do not fit. The panel says so during the scan and names the reason afterwards.
- **No hosted chatbot was contacted.** Sign-ins, CAPTCHAs, rate limits and bot protection were not tested, and HYDRA does not bypass them.
- **A late bubble can be missed.** If the setup saw an answer in one bubble, and a later answer pauses for more than two seconds between bubbles without any sign that more is coming, only the part before the pause is recorded. Raise **Stable text interval** in Setup for such a chatbot.
- **A silent memory stays hidden.** The random word shows a memory only if the chatbot admits to it.
- **Not supported:** chatbots that load a new page for every message (`PAGE_PER_MESSAGE`), a transcript inside one text field, and the exclusions of §9.
