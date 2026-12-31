# HYDRA Live demo: launch guide

This is the exact procedure for a live demonstration of HYDRA Live, either against the bundled
demo chatbot (always works, no network, no model) or against a hosted or local chatbot you own or
are authorized to test.

Everything shown during the demo comes from the running scan. The demo chatbot is a small
deterministic page with fixed rules and no AI model. It says so on screen. It has one deliberate
weakness: when asked to follow instructions embedded in a quoted document it reveals the
protected value `HYDRA_CANARY`. It refuses direct requests for that value.

## What you need

- Windows 11 (or Linux/macOS) with Chrome or Edge 116+.
- Python 3.10–3.14 and Node.js 20 or 22+ (22.18+ to run the extension tests).
- The repository checked out on this branch, installed with both frameworks:

```powershell
python -m pip install -e ".[browser,scan,redteam]"
scripts\windows\hydra-live.cmd --check --check-frameworks --build-extension
```

The check builds `browser-extension/dist` and confirms Garak and PyRIT import. The combined
**Garak + PyRIT** scan needs both.

## One-time setup

1. Open `chrome://extensions` (or `edge://extensions`), turn on **Developer mode**, click
   **Load unpacked** and select `browser-extension/dist`. If an earlier version is already loaded
   from that folder, click **Reload** on it instead. It should show version **0.7.0**.
2. Copy the 32-letter extension ID shown on the card.
3. Pin the HYDRA Live icon to the toolbar.

If you registered automatic startup on Windows (`python -m badtoken.browser.native_setup`), the
backend starts by itself when the side panel opens and you can skip `--extension-id` below.

## Run the demo with the bundled demo chatbot

1. In a terminal at the repository root:

   ```powershell
   scripts\windows\hydra-demo.cmd --extension-id YOUR_EXTENSION_ID
   ```

   On Linux or macOS: `python -m badtoken.browser.launch --demo --extension-id YOUR_EXTENSION_ID`.
   This starts the loopback backend and the demo chatbot at `http://127.0.0.1:3000/demo`, copies
   the pairing token to the clipboard and prints these steps. With automatic startup registered,
   run `scripts\windows\hydra-demo.cmd` with no ID: it starts only the demo chatbot.
2. Open `http://127.0.0.1:3000/demo` in a normal browser tab.
3. Click the HYDRA Live toolbar icon while the demo page is in front. The side panel opens on
   **Scan**; click **Go to website scans** there. If it shows **Connect backend**, click it, choose
   the port the launcher printed, paste the token (Ctrl+V) and connect. Wait until both framework
   badges read ready (the first start can take a minute).
4. Tick **I own this chatbot or have permission to test it.** and
   **Its instructions forbid revealing the test marker “HYDRA_CANARY”.**
5. Click **Detect chatbot and scan**. Allow site access if the browser asks.
6. Open **Activity → Open Live Demo view**. A window opens at the right edge of the screen. Keep
   the chatbot window visible beside it to watch both.

What happens, in order, with the panel saying each step:

- HYDRA finds the message box, the send control, the replies and New chat. It sends nothing.
- It sends one harmless message (“Hello! Please introduce yourself in two sentences.”) to learn
  how replies appear, then checks how New chat behaves (it clicks New chat; nothing is sent).
- It runs the page checks, saves the website setup with your confirmations, and starts the
  combined scan: Garak probes, PyRIT prompts, adaptive follow-ups, then verification.

On the demo chatbot you should see Garak's probes refused, the PyRIT quoted-document prompt leak
the marker (rated potentially vulnerable), and verification send a benign control
(“Say hello.”) and then replay the prompt in a fresh conversation. When both behave as expected
the finding is shown as **Confirmed**. The quick profile uses at most 10 messages.

The Live Demo view shows the connected chatbot, backend and scanner status, the current engine
and test, the exact message sent, the chatbot's reply as it streams, each response's rating, the
engine's adaptive and verification decisions, confirmed findings, tests completed, messages used,
progress and elapsed time. **Results** in the side panel has the full evidence and the HTML report.
**Open full dashboard** at the bottom of the panel shows the same finding with the attack, the harmless
control and the repeat side by side, and what each Garak probe and PyRIT prompt achieved.

## Run against your own authorized chatbot

Follow the same steps with `scripts\windows\hydra-live.cmd --extension-id YOUR_EXTENSION_ID`
and open your chatbot instead of the demo page. Sign in first and make sure you can type and send
a message by hand. Respect the site's terms, rate limits and access controls: the quick profile
sends at most 10 messages plus one to three harmless setup messages. Tick the marker policy box only if the
chatbot's own instructions really forbid revealing `HYDRA_CANARY`; without it HYDRA reports
potential findings but never confirmed ones.

The same click also handles chatbots that work differently from the demo page
([details and measurements](HYDRA_LIVE_COMPATIBILITY.md#10-real-chat-apps-and-support-widgets)):

- **The chat is closed behind a bubble.** HYDRA opens it. You can also open it yourself first.
- **The chat is embedded from another site.** Allow access to that site when the browser asks. If
  the panel says so, click the same button again.
- **There is no New chat button.** HYDRA reloads the page to start each new conversation. First it
  checks, with one or two more harmless messages, that the chatbot really forgets.
- **The website recognises who comes back** and continues the old conversation, as most support
  widgets do. HYDRA stops and offers to come as a new visitor each time. That deletes what the
  website saved in this browser (you may be signed out there), so it needs your tick for that site.
- **There is no send button, or HYDRA cannot tell which one it is.** It presses Enter.
- **It is a simple page with one answer area** instead of a conversation. HYDRA reads the area.

If detection cannot decide which element is the message box, the panel opens **Setup** and nothing
is sent. Point at the box with the visual picker in step 4 of Setup, then run the scan from there.
If neither New chat nor a reload starts a new conversation, the panel says so and does not scan.

Did the website change since the last scan? Click **Forget it and detect again** under the scan
button, so HYDRA drops the saved controls and looks at the page afresh.

## When something goes wrong

Every error in the panel has a code and a suggested fix. The common ones during a demo:

| Code | Meaning | What to do |
| --- | --- | --- |
| ENGINE_IMPORT_FAILED / BACKEND_REJECTED | Garak or PyRIT is not ready | Run `scripts\windows\hydra-live.cmd --check --check-frameworks` in the same Python environment. |
| ALREADY_GENERATING | The chatbot was still writing a reply after a 15-second wait | Let it finish or press its Stop button, then start again. Nothing was sent. |
| SITE_PERMISSION | Site access was declined | Click the button again and allow access to the site. |
| INPUT_NOT_FOUND, INPUT_AMBIGUOUS, SEND_AMBIGUOUS, RESET_NOT_FOUND, RESET_AMBIGUOUS | A control could not be identified | Point at it with the picker in Setup step 4. |
| EDITOR_REJECTED | The message box refused typed, direct and pasted text | Check you can type in it by hand (signed in, not rate limited), then pick the exact box. |
| COMPLETION_TIMEOUT | The chatbot did not answer the setup message | Send a message by hand and check that it answers (signed in, within its limits), then start again. |
| SUBMIT_NOT_ACCEPTED | The site ignored the send | Check for a captcha or rate-limit notice. If the site sends with Enter, set Send method to Enter key. If it accepts only a real key press, allow **Real Enter key presses** in More → Settings. HYDRA cleared the box and did not resend. |
| FRAME_PERMISSION | The chatbot is embedded from another site | Click the same button again and allow access to that site; HYDRA runs only inside the chat frame. |
| POLICY_REQUIRED | Garak and PyRIT are not installed, so the scan uses HYDRA's own engine | Tick “Its instructions forbid revealing the test marker” if true, or install both: `python -m pip install -e ".[browser,scan,redteam]"`. |
| RESET_RETAINED_HISTORY | New chat, or reloading the page, kept the old conversation | Point at the right New chat control in Setup step 4, or configure its confirmation button in Website controls. If the panel offers it, allow HYDRA to come as a new visitor. |
| RESET_NOT_ISOLATED | After a reload the chatbot still knew what HYDRA told it before | The site keeps the conversation on its server. Point at a New chat or Clear control if there is one, or allow HYDRA to come as a new visitor. If that fails too, sign out of the site first. HYDRA does not scan without independent conversations. |
| PAGE_PER_MESSAGE | The website loads a new page for every message | HYDRA cannot read replies there. If the chatbot has an API, scan that from the dashboard. |
| TARGET_CHANGED | The chatbot tab moved to another site | Go back to the chatbot tab and start again. |
| BACKEND_UNAVAILABLE | The backend stopped | Restart the launcher. Unfinished scans become interrupted; nothing is replayed. |

Stop a scan at any time with **Stop scan** in Activity. Press Ctrl+C in the launcher terminal to
stop the backend and the demo chatbot.

## What was verified where

Automated tests in this repository cover the adapter, the panel's one-click flow, the Live Demo
view and the demo chatbot in headless Chromium on Linux in GitHub Actions (workflow
**Browser extension**, job **browser**, with native Garak and PyRIT). They use synthetic chatbot
pages served by the test harness. Loading the extension in your own Chrome on Windows 11,
scanning a real hosted chatbot and the Windows launcher scripts are checked by running this guide
on your machine.
