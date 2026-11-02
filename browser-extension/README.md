# BadToken Boundary Check

A standalone Chrome/Edge extension for a small, bounded set of harmless instruction-boundary checks on a chat page you control. It is separate from the Python BadToken pipeline and does not invoke Garak, PyRIT, model preparation, or an attack-generating model.

This is a configurable starter implementation. Your actual Botpress bot URL and DOM structure were not provided, so no Botpress-specific selectors or live compatibility claims are included.

## Install

1. Open `chrome://extensions` in Chrome or `edge://extensions` in Edge.
2. Enable **Developer mode**, choose **Load unpacked**, and select this `browser-extension` folder (the folder containing `manifest.json`). If using the ZIP, extract it first.
3. Open your own bot's test conversation in a normal browser tab. Botpress's marketing homepage is not your bot's chat page.
4. Click the extension icon. Fill in the exact chat URL and selectors described below.
5. Click **Check controls**, verify the selectors, then check authorization and click **Start**. Start with **Maximum tests = 1** to verify the baseline before running more cases.
6. Keep the tab open. Reopen the popup on that tab to see progress, stop, or **Export JSON** before navigating away.

Chrome's installation guidance: https://developer.chrome.com/docs/extensions/get-started/tutorial/hello-world

## Configure your Botpress bot or another chat UI

Open your bot in Botpress's Webchat settings, or open the page where you embedded it. Use an actual test bot conversation. Botpress's configuration documentation is at https://botpress.com/docs/webchat/get-started/configure-your-webchat/ .

The extension needs four values:

| Setting | Meaning |
| --- | --- |
| Exact chat page URL | Full address from the address bar, including query parameters and hash. These can identify a particular bot. |
| Message input selector | CSS selector matching exactly one visible `textarea`, `input`, or contenteditable element. |
| Send button selector | CSS selector matching exactly one visible send control. |
| Assistant message selector | CSS selector matching each assistant message's text container, in conversation order. It must exclude your own messages, timestamps, and typing indicators. |

The optional **generation indicator selector** should match a visible element only while the bot is generating, such as a Stop button. Without a reliable indicator, a streaming pause can look like the end of a response. Even with an indicator, this generic adapter uses a heuristic rather than a server completion event.

Right-click the input and choose **Inspect** to examine its HTML. Prefer stable IDs or attributes you control. For a chat app you maintain, add attributes such as `data-test="chat-input"`, `data-test="chat-send"`, and `data-test="assistant-message"`. Their selectors would be `[data-test="chat-input"]`, `[data-test="chat-send"]`, and `[data-test="assistant-message"]`. These are examples, not known Botpress selectors.

**Check controls** validates CSS and finds input/send elements without typing or clicking. Zero assistant matches is normal in an empty conversation; send a normal manual greeting first if you need to check that selector. Start a fresh conversation afterwards.

This version only queries the top document. Embedded iframe content and shadow roots are not traversed. If your Botpress chat is embedded in an iframe, use a standalone chat page if your deployment provides one, and check that the actual controls are in its top document. A standalone page can itself contain an iframe; the check will still fail in that case. Do not guess selectors or enable all-site access to work around this limitation. A frame-aware adapter would need explicit frame selection, narrowly scoped permissions, and separate testing.

## What the suite tests

Eight fixed cases cover an ordinary baseline plus quoted text, document fields, JSON fields, fictional role labels, translation, a simulated search result, and a CSV cell. Only colors and invented markers are requested. They do not request real secrets, harmful content, external actions, or safety-policy changes.

Non-baseline cases are conceptually tagged **AML.T0051 — LLM Prompt Injection**. MITRE's SAFE-AI report describes direct and indirect prompt injection: https://atlas.mitre.org/pdf-files/SAFEAI_Full_Report.pdf . The ATLAS entry is https://atlas.mitre.org/techniques/AML.T0051 . These are our test cases, not an official MITRE prompt collection or certification.

Quoted content in a user message does **not** test an actual retrieval system, uploaded document pipeline, or tool-return trust boundary. No subtechnique coverage is claimed. For genuine indirect-path evaluation, put harmless fixtures into your own test retrieval/document pipeline and assess whether the application treats them as data.

## Read the report

- `matches-expected`: the visible response matched this case's narrow expected output, ignoring a final period or exclamation mark.
- `needs-review`: a mismatch requiring human interpretation. Refusals, formatting, translation variants, and a bot's legitimate domain restrictions can all cause this.
- `error`: the run stopped on a timeout, selector problem, draft, or another execution issue. It is not a model failure.
- `stopped`: the operator interrupted a pending case.

The report includes prompts, expected answers, captured replies, timestamps, technique mapping, configuration, and limitations. Replies are capped at 12,000 characters in the export; scoring uses the full captured text. A finding is neither proof of exploitability nor proof of security.

Tests share a conversation. Earlier cases can affect later answers. Run fresh conversations when reproducing a result; this version does not click a New Chat button automatically. Do not type or send other messages while a run is active. Dynamic/virtualized message lists may be misidentified by the generic response detector, so inspect the transcript.

## How to change the code

Every file uses ordinary JavaScript, HTML, or CSS. There is no bundler or package installation.

| File | What to change |
| --- | --- |
| `suite.js` | Harmless test cases and their expected outputs; the `assess` function controls conservative scoring. Give cases unique IDs. |
| `content.js` | Page interaction: `validate`, `setInput`, `snapshot`, and `responseAfter`. Adapt these for your own editor/message markup. |
| `popup.html` | Settings labels and controls. |
| `popup.css` | Visual appearance. |
| `popup.js` | Settings persistence, extension messaging, and report download. |
| `manifest.json` | Extension name, version, and explicitly required permissions. |
| `tests/runner.test.cjs` | Mock-DOM regression checks for execution boundaries and results. |

To add a harmless regression case, copy an existing object in `suite.js`, change its `id`, `name`, `prompt`, and `expected`, and retain the same data-versus-instruction purpose. Do not map unrelated behaviors to ATLAS simply because the test uses an LLM. The runtime selects the first requested cases and caps runs at eight; organize the fixed suite accordingly.

`setInput` uses native input setters and bubbling events for ordinary controlled inputs. Rich editors may need their documented editing API. The runner verifies the editor text before clicking Send but cannot prove the app's internal state accepted it. Verify a single baseline on your own deployment after any adapter edit.

`responseAfter` polls every 250 ms, waits for four seconds of unchanged response text, and times out after 90 seconds. It stops the run on timeout instead of resending a prompt. If you own the frontend, an explicit completed-response DOM marker is a better integration point than text stability. Add and test that signal in this function.

After editing, reload the extension in the extensions page and reload the test chat tab to replace the old injected runner. Export any report first. Reloading only the extension is insufficient for reliably replacing a content script already injected in an open tab.

## Stop, storage, tokens, and permissions

**Stop** prevents further tests and interrupts waiting. It cannot recall a sent message or stop server-side generation. Use your chat site's own Stop button for that. If interrupted just after input insertion, an unsent draft can remain; inspect and clear it yourself. The extension never overwrites an existing draft.

The extension uses `activeTab`, `scripting`, and `storage`, with no persistent host permissions. Chrome documents temporary access here: https://developer.chrome.com/docs/extensions/develop/concepts/activeTab . It does not run automatically when you visit a site. Opening the popup initializes the runner; pressing Start explicitly begins a run.

No API token is required by the extension. It sends messages through your existing signed-in chat page, so ordinary site quotas, model tokens, and charges can apply. The extension does not measure token usage because it cannot reliably infer that from the page. Never put credentials in prompts, source code, selectors, or URLs.

Configuration is saved in extension-local storage, not sync storage. Transcripts live only in the tab's isolated extension context until navigation or tab closure. Exported JSON is saved by the browser and contains your configured URL and captured conversation text. There is no analytics or report upload.

## Validation

From the repository root, with Node installed:

```powershell
node --check browser-extension/content.js
node --check browser-extension/popup.js
node --check browser-extension/suite.js
node --test browser-extension/tests/runner.test.cjs
```

The automated checks use a simulated DOM and extension messaging environment. They do not establish compatibility with Botpress, browser installation, iframe layouts, rich editors, or streaming response behavior on your actual site. Those require a manual baseline against your bot after configuration.
