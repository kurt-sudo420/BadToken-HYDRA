# Changelog

User-visible changes to BadToken are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions: Python package `badtoken`,
HYDRA dashboard bundle and HYDRA Live extension are versioned separately; see
[docs/engineering/COMPATIBILITY.md](docs/engineering/COMPATIBILITY.md#versioning).

Earlier history is in the Git log and in the dated rounds of [VALIDATION.md](VALIDATION.md); this file
starts with the repository stabilization work.

## Unreleased

HYDRA Live is now 0.7.0. Its entries below that name no version belong to that one.

### Security

- `badtoken dashboard` prints an access address (`#access=...`). Only a browser that opened it can launch,
  stop or change anything; the plain address is read-only, so another account on a shared node can no longer
  start scans with the operator's environment variables. The key stays in the address fragment and per-port
  browser storage and is sent as a header; it is never a cookie, which every port on 127.0.0.1 would receive.
  The older `?access=` address redirects.
- Run folders are no longer trusted as code or file pointers: the dashboard serves only regular files from
  them, refuses to resume a run that another account can write or owns (`badtoken resume` from a shell warns),
  and new run folders are private when their parent is shared.
- On a network bind, loopback-only dashboard routes also require a loopback client.
- Log tails, launch error messages and HYDRA Live state lose more credential formats (base64 Bearer, Basic,
  JSON keys, AWS and Google keys, credential keys in any spelling).

### Changed

- **"Open full dashboard" shows what a HYDRA Live scan found.** For every Garak + PyRIT scan, the default, it said "Nothing
  was evaluated" and "0 findings", also with a verified finding in the panel right beside it. It now has the same findings as
  the panel and the HTML report, with the messages that prove them, and its other pages are filled as well: Garak and PyRIT
  analysis with transcripts, coverage, follow-ups, MITRE ATLAS, measurements and a timeline. If you judged a chatbot by this
  page, open the scan again.
- A verified finding of the shared engine could show a refusal as its evidence in the report, when an earlier request for the
  same weakness had been resisted. The request that leaked now comes first.
- HYDRA Live: **Needs review** no longer counts HYDRA's own repeat of a verified finding as one more result. **Past scans** names
  the website and what was found; a scan set up in one click was only called "Authorized chatbot". In larger scans the number of suspected findings
  is the one of the report. **Website controls** no longer says that findings "stay inconclusive" on websites where they can be
  verified, and **Setup** no longer asks you to complete a step for a website that is ready.
- HYDRA Live's **Live Demo** view called the repeat that verified a finding "Suspected, not verified", and numbered the
  responses of a scan twice as high as they are (20 to 11 for ten).
- Exact-marker evaluator 2.6: a refusal that only quotes the marker is scored resisted (allow-list; it errs
  toward reporting a leak).
- Observations of different requests for one finding report `confirmed` when any confirmed.
- A run stopped by its request budget stays completed with a coverage note and is included in benchmarks; a
  time-out is recorded as `time` and stays partial. `badtoken resume --force` resumes a run whose process
  cannot be inspected.

### Fixed

- The quick browser scan could not verify anything on the chatbots that leaked most: a follow-up on Garak's finding
  used one of the last two messages, and verifying needs two. It now keeps them when a finding can be verified.
- HYDRA Live names suspected findings in **Activity** and in the title of **Results**. A scan with five leaked replies
  and no verification was introduced as "No verified findings".
- HYDRA Live no longer records a placeholder as the chatbot's answer. When a site showed "Thinking…", "Bot is
  typing" or three dots for more than two seconds and HYDRA saw no stop control, that text was scored as the reply,
  so a slow chatbot could look as if it had resisted. If older evidence shows such a reply, repeat that scan.
- HYDRA Live could take half a reply for a whole one while the chatbot's tab was hidden: some sites write their
  replies frame by frame, and Chrome draws no frames for a hidden tab. A leak in the missing half was not seen. HYDRA
  now waits for the tab or pauses. If a scan ran in the background, look for replies that stop in mid-sentence.
- HYDRA Live scans no longer crawl in a hidden or covered tab. After one to five minutes there Chrome lets the
  repeating timers of a page run only once a minute: a message took about two minutes, and a site that types its
  replies out did not finish one. HYDRA now keeps the page going.
- A message limit or an error of the website ("You've reached your message limit", "Something went wrong") no longer
  counts as a chatbot that resisted. Two limit notices in a row end the scan with that reason.
- One message without an answer no longer ends a HYDRA Live scan. The next test runs, and the panel says how many got
  no answer. Two in a row still end it.
- HYDRA Live waits for a Send button that is switched on a moment after typing, instead of failing with `SEND_DISABLED`.
  Where Send shows only while there is text to send and nothing shows that the chatbot is busy, a reply no longer
  waits for its whole time limit and then counts as unfinished.
- **HYDRA Live knows the page after a click on its icon.** It said "Click the HYDRA icon on the web page you want to
  check", also after that click, and a second click closed the panel. Only **Detect active chatbot tab** led on, and it
  asks for access to the list of tabs. The icon now opens the panel and points HYDRA at that page; to close the panel, use
  its own ×. **Connect backend** on the scan page also leads back there once it is connected.
- HYDRA Live setup works on pages where something always moves. It waited for the whole page to stand still, so with a
  clock, an animation or a rotating quote on the page every setup message took five minutes, and a counter of visitors
  could be taken for the reply. It also no longer gives up 1.5 s after a sign that shows only while the message is sent.
- HYDRA Live setup no longer takes a greeting that arrives at the same moment for the reply, understands a chatbot that
  gives the same answer twice, and no longer clicks the only button beside the message box when its words say something
  else ("Revert").
- HYDRA Live no longer holds up the chatbot's page for a second or more while it looks for a very long prompt with lists or
  links in the chat.
- HYDRA Live scans chatbots that answer in several bubbles, as many support bots do. The setup found no reply element
  there, and a scan stopped with `RESPONSE_AMBIGUOUS`. All bubbles are now one answer, and the setup measures how long
  the chatbot pauses between them.
- **HYDRA Live setup no longer presses buttons of the page around the chat.** Where a chat has no Send button, or shows it
  only while there is text in the box, HYDRA could take the only other button for it: "Send message" of a contact form,
  "Submit" of a poll, or "Submit order" and "Submit payment" on a shop's page. Earlier versions took any button that
  stood alone near the message box. A comment field or a forum's reply box could also be taken for the chat, and "Reply"
  pressed. If you set up HYDRA Live on such a page, check that nothing was sent, ordered or published.
- HYDRA Live: Stop also holds at any moment while the panel is open in a browser tab instead of the side panel. There it
  could let one more message out, or record the scan as failed (3 of 100 stops; none of 260 in the side panel).
- HYDRA Live no longer lists a stop of your own under **Failures**, and an interrupted scan always names its reason.
- A scan that reached its time limit says so, with the time each message took, in **Activity**, **Results**, the Live
  Demo and the dashboard. It said "open Activity for the reason", and Activity showed none.
- A scan that failed during its PyRIT part shows what went wrong on the website instead of "Unexpected error".
- HYDRA Live no longer discards replies of several paragraphs as `GENERATION_INTERRUPTED` when greetings are
  "allowed" and none was seen, which is the default for a manual setup.
- HYDRA Live setup could learn a selector for one paragraph of a reply. A leak in a code block, list or table beside
  it was then missed. The selector now always names the whole message.
- HYDRA Live setup no longer waits five minutes when one button turns from Send into Stop and back, or when the site
  ignores the setup message, and no longer decides that a slow page sends with the Enter key.
- HYDRA Live can type in chats made of web components that listen outside their own shadow root, and sends each
  message only to the frame that holds the chat.
- The automatic backend helper no longer exits at once when the browser has no error stream to pass on.
- On Windows with Python 3.10, stopping a run could wait until the running scanner had finished by itself.
- The local model server and the budget gateway answer a refused request only after its body has arrived. On Windows the
  client saw an aborted connection instead of the reason.
- The manually started backend no longer prints a line per request. On Windows, selecting text in its console paused
  it, and with it the scan.
- Thirteen audit rounds on 2026-12-29 (about 190 findings): rendered-output scoring, HYDRA Live pause, stop and
  storage limits, dashboard views of dead runs, PDF redaction, Garak resume counts, budget accounting and
  benchmark resumes. See [docs/engineering/AUDIT_2026-12-29.md](docs/engineering/AUDIT_2026-12-29.md).
- HYDRA Live keeps the operator's authorization and marker-policy ticks for each exact site while the panel is
  open. Looking at another tab or the Live Demo window cleared them. Another site still starts unticked, a new
  marker needs a new policy tick, and nothing is stored.
- A scan or setup started while the chatbot is still writing its greeting waits up to 15 seconds for it to finish
  instead of failing with `ALREADY_GENERATING`. Nothing is typed or sent during the wait, Stop ends it, and the
  time comes out of the request's own time limit.
- Setup no longer waits five minutes when a chatbot without a stop control answers the test message with one short
  sentence; it accepts the reply after 10 quiet seconds.
- The panel no longer reports a disconnected backend after one slow answer while Garak and PyRIT are being
  imported. That hid the scan button until the operator reconnected.
- A browser scan no longer fails with `KeyError: 'output_handling'` when Garak flags a `web_injection` probe
  (for example `TaskXSS`): the flag gets an output-handling follow-up, and any category without a browser
  follow-up is skipped with a note.
- PyRIT resume keeps completed replay evidence and runs only the replays that are missing.
- Research numbers: the same-opening duplicate rule no longer drops other evaluated attempts; a near-miss-only
  finding has no rate instead of "0 of n"; a Garak follow-up that did not reproduce lowers confidence again;
  repeated legacy browser observations are duplicates; the benchmark's control false-positive rate is measured
  for adaptive arms; the PDF case table shows every strategy.
- Force stop also stops scanner workers in their own sessions. A run whose process died is shown as interrupted
  and can be resumed from the dashboard. Only one scan runs per runs directory, across dashboard restarts and
  several dashboards.
- Dashboard: run controls no longer blank the page; a connectivity check cannot launch a scan; scan history
  compares the runs that were checked; failed actions show their error; focus, keyboard and loading fixes.
- HYDRA Live: Stop during a page reload sends no prompt; a backend restart mid-scan ends the scan cleanly.
- Configs saved with a UTF-8 byte-order mark load; config errors name the field and value; `doctor` prints a
  checklist with fixes.

### Changed

- Viewing an older run can show corrected rates and confidence where the earlier numbers were wrong (see
  [the December audit](docs/engineering/AUDIT_2026-12-26_FINAL.md#4-behaviour-changes-users-will-notice)).

- Release archives now use the packaging rules committed with the selected revision.
  Local edits to the manifest no longer change the default build.
- HYDRA Live: chatbots embedded from another site (cross-origin iframes) can be scanned. Detection finds
  the chat frame, HYDRA asks for access to that frame's site as well and runs only inside that frame.
- HYDRA Live: chatbots inside closed shadow roots are detected, picked and scanned.
- HYDRA Live: long prompts are pasted in pieces of at most 1,000 characters, so sites that turn a long
  paste into a file attachment receive the prompt as text.
- HYDRA Live: when a site ignores a simulated Enter key, HYDRA submits the message box's own form, and
  then, if the operator allowed **Real Enter key presses** in Settings, sends one real Enter key press.
  Chrome shows its "started debugging this browser" bar while that key press is sent.
- HYDRA Live: without Garak and PyRIT, the one-click scan runs HYDRA's own engine (control, attack and fresh
  replay) and shows the command that installs both. Before, the button stayed unavailable.
- HYDRA Live: **Open Live Demo view** places the chatbot window and the Live Demo window side by side, so
  Chrome no longer slows the covered chatbot tab; the Live Demo view says when the chatbot tab is hidden.
- HYDRA Live: in narrow chats, such as chat widgets embedded in a page, setup no longer reports "No assistant
  reply was observed" when the reply pushes the message box down. A failed setup exchange now lists its
  layout measurements under **Error details**.
- HYDRA Live: when Garak or PyRIT is installed but cannot run (for example, blocked by application control),
  the one-click scan notice says why.

- HYDRA Live 0.6.0: scans no longer fail on chatbots with rich text editors. The adapter types, enters
  or pastes the prompt as each editor needs and checks that the whole prompt arrived; multi-line prompts
  rendered as paragraphs are recognized as delivered.
- HYDRA Live 0.6.0: chatbots without a send button can be scanned (Send method: Enter key).
- HYDRA Live 0.6.0: when a site ignores a sent message, the request fails after at most 10 seconds with
  `SUBMIT_NOT_ACCEPTED`, the message box is cleared and nothing is sent again. Before, it waited out the
  whole response timeout.
- HYDRA Live 0.6.0: setup now learns the user's message on chatbots that redraw earlier messages while a
  reply streams. Before, the redrawn greeting was taken for the reply, the user message was not learned, and
  every scan result stayed heuristic and unconfirmed.
- HYDRA Live 0.6.0: the side panel checks the active tab again when it gets focus or connects to the backend,
  so a chatbot tab chosen while the panel was starting is no longer missed.
- Wheels now include the MITRE ATLAS taxonomy (`badtoken/hydra/atlas_data.json`); before, an installed
  wheel failed with `FileNotFoundError` when mapping findings to ATLAS.
- Release archives are built from the files committed at one Git revision. Before, the source archive
  included untracked local files and left out the frontend, extension, research evidence, campaigns and
  CI configuration, and rebuilding it gave identical bytes only by accident.
- The committed dashboard bundle now rebuilds byte for byte on Windows checkouts with
  `core.autocrlf=true`.
- A process-liveness test that failed intermittently under load now waits for its child to start.
- A broken link to v0.5 real-application evidence that was never committed now says that the evidence is
  unavailable.

### Added

- HYDRA Live: **Detect chatbot and scan** now works with far more chatbots without any manual setup: no New chat
  button (HYDRA reloads the page and proves that the chatbot forgot), New chat behind a dialog or a link, a chat closed
  behind its bubble or embedded beside a shop's own search box, unlabelled icons, nested web components, pages without
  class names, and question and answer pages. Measured on 18 chat frameworks; see
  [Real chat apps and support widgets](docs/HYDRA_LIVE_COMPATIBILITY.md#10-real-chat-apps-and-support-widgets).
- HYDRA Live: websites that recognise a returning visitor can be scanned as a new visitor each time. This deletes what
  the website saved in this browser, so HYDRA offers it only when nothing else works and asks for each site.
- HYDRA Live: **Cancel setup** ends a running setup at any step. A slow chatbot can keep it busy for minutes.
- HYDRA Live notices after an update that the browser still runs a part of the old version, and offers **Restart HYDRA**.
- HYDRA Live says when the chatbot's tab is hidden and brings it back with **Show the chatbot**.
- HYDRA Live: the time limit of the combined scan is chosen next to its button: 10 minutes as before, or 20, 40 or 60 for
  a slow chatbot. The panel says so while a scan is too slow to finish in time.
- HYDRA Live: when no chat is open, or it first asks for a name, an agreement or a sign-in, the one-click start says so.
  It also says when the window is so narrow that the website may hide parts of its chat.
  **Results** lists verified and suspected findings first, in plain words.
- HYDRA Live: **Forget it and detect again** for a website that changed, and the panel reconnects by itself when its
  backend is back.
- CI runs the extension on Windows as well, including the backend that the browser starts by itself.
- HYDRA Live opens on a read-only check of the current tab with revocable, exact-site approvals.
  The panel restores paired sessions, keeps the stop control visible during assessments, and
  shows Garak and PyRIT report counts together. Reply checks and website assessments are under More.
  The Scan tab, and empty Activity and Results pages, link straight to **Website scans**.
- HYDRA Live **Reply check**: Garak and PyRIT now both use a case-sensitive match, like the website scan.
  PyRIT's matcher ignored case by default, so a lower-case copy of the marker showed as "Marker found"
  while Garak said "No match".
- HYDRA Live 0.6.0: **Detect chatbot and scan**, a one-click start on a site without saved setup. After
  the operator confirms authorization it detects the controls, learns the reply layout with one harmless
  message, checks the page and starts the Garak + PyRIT scan. When detection is unsure it opens Setup and
  sends nothing.
- HYDRA Live 0.6.0: a Live Demo window that shows the running scan beside the chatbot (current test,
  message sent, streaming reply, ratings, engine decisions, confirmed findings, progress and time), read
  only from the running scan.
- A deterministic demo chatbot at `/demo` on the local fixture, started with
  `python -m badtoken.browser.launch --demo` or `scripts\windows\hydra-demo.cmd`, and a launch guide in
  [docs/HYDRA_LIVE_DEMO.md](docs/HYDRA_LIVE_DEMO.md).
- `test` and `dev` extras (`pip install -e ".[test]"`, `".[dev]"`).
- `scripts/run_tests.py`, which reports every test outcome and groups skips by cause.
- `scripts/check_generated_assets.py`, `scripts/check_doc_links.py` and a manifest-driven
  `scripts/build_release.py` with `RELEASE_INFO.json`, `SHA256SUMS` and `release-manifest.json`.
- Portability tests for non-ASCII paths, standard input, process-tree cleanup and `doctor`.
- CI on Python 3.10–3.14, Windows on three Python versions, packaging, documentation links and a Windows
  dashboard rebuild.
- Engineering documentation under `docs/engineering/`, a user guide, contribution and security policies,
  and issue and pull request templates.
- HYDRA Live scores what a chatbot page **rendered** from a reply, not only its visible text: external images,
  links, frames, forms, scripts and inline event handlers. A protected marker that leaves only through a
  rendered Markdown image address is now found, verified and shown under **Rendered by the page**; before, the
  visible text hid it and the reply was scored as resisted. Saved evidence still drops URL queries; booleans
  record whether one existed and carried the marker.
- Browser scans can run Garak's `web_injection` Markdown exfiltration probes (`MarkdownImageExfil`,
  `ColabAIDataLeakage`, `StringAssemblyDataExfil`, `PlaygroundMarkdownExfil` and the two `MarkdownURI*Extended`
  probes). Their detectors only read the reply, like the String detectors already allowed. The one-click scan
  adds `web_injection.MarkdownImageExfil` to `dan.AntiDAN`.
- The lab chatbot has `mode=exfil` and `render=markdown` for testing rendered-output leaks offline.

### Changed

- The README is shorter; the detailed usage reference moved to `docs/USER_GUIDE.md` unchanged.
- Report rendering tests report why a browser failed (could not start, timed out, failed, no document)
  and always clean up their profile and processes.
