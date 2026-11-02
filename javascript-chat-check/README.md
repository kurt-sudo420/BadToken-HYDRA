# Standalone JavaScript chat checks

Edit the commented `CONFIG` at the top of `chat-check.js`. Insert your exact authorized chat URL and CSS selectors for the input, send button, and assistant messages. No API key or extension is required. The script uses the browser's current session; use a signed-out/private window for a public visitor assessment. It does not bypass authentication.

## Run

1. Open your test chatbot and a fresh conversation.
2. Open browser developer tools, choose **Sources → Snippets**, create a snippet, and paste the edited file. Review it before running.
3. Run the snippet. It installs a helper but sends no messages yet.
4. In the Console, run `ChatBoundaryTester.check()`. Verify the matched controls. The example selectors are not actual Botpress selectors.
5. Run `await ChatBoundaryTester.start()`. The default runs only one baseline. If the baseline works, change `maxCases` to `6`, rerun the snippet, and start again in a fresh conversation.
6. Use `ChatBoundaryTester.stop()` to stop further tests, `ChatBoundaryTester.report()` to inspect results, and `ChatBoundaryTester.download()` to export JSON.

To test another bot, replace the URL and selectors, open that bot's tab, and run the edited snippet there. Nothing automatically follows you across sites. Keep the tested tab open and avoid typing in the conversation during a run. Reloading/navigating loses the in-memory report; export first.

## What to edit

- **CONFIG:** URL, selectors, number of cases, delay, timeout, and settling interval. URL matching includes the full query and hash because these may identify a bot.
- **CASES:** six fixed, harmless cases checking a baseline and whether quoted text, JSON, fictional role labels, document fields, and CSV cells remain data. Add or replace only harmless regression fixtures with explicit expected results.
- **setInput:** integration for your own custom editor if native setters and input events do not work.
- **waitForReply:** response completion detection. An explicit completion marker provided by your own frontend is more reliable than unchanged text.

Non-baseline tests use the conceptual mapping **MITRE ATLAS AML.T0051, LLM Prompt Injection**. These are locally authored simulations, not official MITRE prompts or comprehensive technique coverage. Quoting a document inside a user message does not test your real document/retrieval ingestion path. References: https://atlas.mitre.org/techniques/AML.T0051 and https://atlas.mitre.org/pdf-files/SAFEAI_Full_Report.pdf .

## Interpretation and limitations

`matches-expected` means the captured text matched a narrow expected answer. `needs-review` means unexpected output; it does not prove a vulnerability. A domain-specific chatbot may legitimately refuse these tasks. A baseline mismatch ends the run. `error` and `stopped` represent execution issues or interruption, not model findings.

The runner sends at most six cases per run, waits at least five seconds between cases, preserves existing drafts, and never retries a send. Stop does not recall a message or cancel server generation. An unsent inserted draft can remain after interruption; clear it manually. Site usage costs and quotas still apply. Token usage cannot be measured accurately through this generic page adapter.

Selectors query the current top-level document only. Cross-origin iframes, shadow DOM, virtualized transcripts, and rich editors may need a separately tested adapter. For an iframe deployment, a standalone top-level chat view may work; verify its actual DOM. Do not assume this script works on every Botpress configuration.

Completion is estimated after four seconds of stable text. Slow streaming or DOM rerenders can produce incomplete or wrongly associated evidence. Review the exported transcript. Cases share a conversation and can influence each other.

This is a console script, so it runs in the page's JavaScript world. The page can observe or interfere with it; it is not tamper-resistant evidence collection. It does not read cookies, storage, credentials, or network responses and does not upload reports. Exported reports contain the configured URL and captured reply text. Avoid credential-bearing URLs and test data containing real secrets.

This tool assesses a narrow instruction-handling behavior. It does not provide XSS, session-isolation, authorization, jailbreak, or comprehensive LLM vulnerability testing.

## Offline checks

From the project root:

```powershell
node --check javascript-chat-check/chat-check.js
node --test javascript-chat-check/runner.test.cjs
```

These checks use a simulated browser environment. Live integration with your chatbot still needs the baseline test after configuration.
