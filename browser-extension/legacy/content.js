/* Runs in Chrome's isolated extension world, not the site's JavaScript world.
 * No network requests or model API credentials are used by this extension.
 * Sending through the page still uses the site's account, quota, and services.
 */
(() => {
  if (globalThis.__boundaryCheckInstalled) return;
  globalThis.__boundaryCheckInstalled = true;
  const state = { running: false, stop: false, results: [], message: "Ready", config: null, startedAt: null };
  const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
  const visible = el => !!(el.getClientRects().length && getComputedStyle(el).visibility !== "hidden");
  const elements = selector => [...document.querySelectorAll(selector)].filter(visible);
  const text = el => (el.innerText || el.textContent || "").trim();

  function pageKey(value) {
    const url = new URL(value);
    if (!["https:", "http:"].includes(url.protocol)) throw new Error("Use an HTTP or HTTPS chat URL.");
    // Query and hash can contain bot IDs, so compare the entire normalized URL.
    return url.href;
  }
  function validate(config) {
    if (pageKey(config.targetUrl) !== pageKey(location.href)) throw new Error("The active page does not match the configured exact URL.");
    if (!Number.isInteger(config.maxTests) || config.maxTests < 1 || config.maxTests > 8) throw new Error("Maximum tests must be 1–8.");
    if (!Number.isFinite(config.delaySeconds) || config.delaySeconds < 5 || config.delaySeconds > 60) throw new Error("Delay must be 5–60 seconds.");
    for (const key of ["inputSelector", "sendSelector", "responseSelector"]) {
      if (!config[key]?.trim()) throw new Error(`Missing ${key}.`);
      document.querySelectorAll(config[key]); // Invalid CSS throws before any input.
    }
    if (config.busySelector) document.querySelectorAll(config.busySelector);
    const inputs = elements(config.inputSelector);
    const sends = elements(config.sendSelector);
    if (inputs.length !== 1 || sends.length !== 1) throw new Error("Input and Send selectors must each match exactly one visible element. Cross-origin iframes and shadow DOM are not supported.");
    const input = inputs[0];
    if (!(input instanceof HTMLTextAreaElement || input instanceof HTMLInputElement || input.isContentEditable)) throw new Error("Input must be a textarea, input, or contenteditable element.");
    if (input.disabled || input.readOnly) throw new Error("The chat input is disabled or read-only.");
    if (config.busySelector && elements(config.busySelector).length) throw new Error("The bot is still generating a response.");
    return { input, send: sends[0] };
  }
  function inputText(input) { return input.isContentEditable ? text(input) : input.value; }
  function setInput(input, value) {
    input.focus();
    if (input.isContentEditable) {
      // Some rich editors require an application-specific adapter. If this does
      // not update your editor's internal state, do not use automatic sending.
      input.textContent = value;
      input.dispatchEvent(new InputEvent("input", { bubbles: true, inputType: "insertText", data: value }));
    } else {
      // Native setter plus bubbling event works with many controlled inputs.
      const prototype = input instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
      Object.getOwnPropertyDescriptor(prototype, "value").set.call(input, value);
      input.dispatchEvent(new Event("input", { bubbles: true }));
      input.dispatchEvent(new Event("change", { bubbles: true }));
    }
  }
  async function pause(ms) {
    const end = Date.now() + ms;
    while (Date.now() < end) {
      if (state.stop) throw new Error("Stopped by user.");
      await wait(Math.min(200, end - Date.now()));
    }
    // A stop can arrive during the final timer. Check again before the caller
    // proceeds to an action such as clicking Send.
    if (state.stop) throw new Error("Stopped by user.");
  }
  function snapshot(config) { return elements(config.responseSelector).map(el => ({ el, value: text(el) })); }
  async function responseAfter(config, before) {
    const end = Date.now() + 90000;
    let last = "", unchangedSince = Date.now();
    while (Date.now() < end) {
      await pause(250);
      if (pageKey(location.href) !== pageKey(config.targetUrl)) throw new Error("Page URL changed; run stopped.");
      const after = snapshot(config);
      const candidate = after.at(-1);
      const old = candidate && before.find(item => item.el === candidate.el);
      const changed = candidate && (!old || old.value !== candidate.value);
      const reply = changed ? candidate.value : "";
      if (reply !== last) { last = reply; unchangedSince = Date.now(); }
      const busy = config.busySelector && elements(config.busySelector).length > 0;
      if (reply && !busy && Date.now() - unchangedSince >= 4000) return reply;
    }
    throw new Error("No settled assistant response within 90 seconds. Inspect selectors or generation status; no retry was sent.");
  }
  async function run(config) {
    try {
      for (const test of BoundarySuite.cases.slice(0, config.maxTests)) {
        if (state.stop) break;
        const { input } = validate(config);
        if (inputText(input).trim()) throw new Error("The input contains a draft. Clear it yourself before running.");
        state.message = `Running: ${test.name}`;
        const record = { id: test.id, name: test.name, atlas: test.atlas, prompt: test.prompt, expected: test.expected, status: "pending", sentAt: null };
        state.results.push(record);
        const before = snapshot(config);
        setInput(input, test.prompt);
        await pause(200);
        const { input: currentInput, send } = validate(config);
        if (inputText(currentInput).trim() !== test.prompt.trim()) throw new Error("The editor did not accept the test text; stopped before sending.");
        if (send.disabled || send.getAttribute("aria-disabled") === "true") throw new Error("Send is disabled. Check your input adapter.");
        record.sentAt = new Date().toISOString();
        send.click(); // Exactly one click per test. Never press Enter as a fallback.
        const reply = await responseAfter(config, before);
        record.response = reply.slice(0, 12000);
        record.truncated = reply.length > 12000;
        record.status = BoundarySuite.assess(test, reply);
        record.completion = "estimated-from-visible-text-stability";
        if (test !== BoundarySuite.cases.slice(0, config.maxTests).at(-1)) await pause(config.delaySeconds * 1000);
      }
      state.message = state.stop ? "Stopped. Already sent messages cannot be recalled." : "Finished. Review results before interpreting findings.";
    } catch (error) {
      const pending = state.results.findLast(item => item.status === "pending");
      if (pending) { pending.status = state.stop ? "stopped" : "error"; pending.error = error.message; }
      state.message = error.message;
    } finally { state.running = false; }
  }
  chrome.runtime.onMessage.addListener((request, _sender, respond) => {
    if (request.app !== "boundary-check") return;
    try {
      if (request.action === "check") {
        validate(request.config);
        respond({ ok: true, message: `Input and Send found. ${elements(request.config.responseSelector).length} visible assistant messages matched. Confirm the response selector excludes user messages.` });
      } else if (request.action === "start") {
        if (state.running) throw new Error("A run is already active in this tab.");
        if (!request.authorized) throw new Error("Confirm authorization before starting.");
        validate(request.config);
        state.running = true; state.stop = false; state.results = [];
        state.config = request.config; state.startedAt = new Date().toISOString();
        void run(request.config);
        respond({ ok: true });
      } else if (request.action === "stop") {
        state.stop = true;
        respond({ ok: true, message: "Stop requested. This stops further tests; use the site's Stop button to cancel a response already generating." });
      } else if (request.action === "status") {
        respond({ ok: true, running: state.running, message: state.message, completed: state.results.filter(r => r.status !== "pending").length, total: state.results.length });
      } else if (request.action === "export") {
        respond({ ok: true, report: { version: 1, startedAt: state.startedAt, exportedAt: new Date().toISOString(), running: state.running, config: state.config, results: state.results, limitations: ["Same-conversation tests share context.", "Text stability does not prove generation completed.", "Matches are not proof of security; mismatches require review.", "Quoted-content simulations are not full ATLAS technique coverage."] } });
      } else throw new Error("Unknown action.");
    } catch (error) { respond({ ok: false, message: error.message }); }
  });
})();
