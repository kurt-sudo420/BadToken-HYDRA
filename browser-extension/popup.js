const fields = ["targetUrl", "inputSelector", "sendSelector", "responseSelector", "busySelector", "delaySeconds", "maxTests"];
const status = document.getElementById("status");
let targetTabId;
let busy = false;
function config() {
  const value = Object.fromEntries(fields.map(key => [key, document.getElementById(key).value.trim()]));
  value.delaySeconds = Number(value.delaySeconds);
  value.maxTests = Number(value.maxTests);
  return value;
}
async function send(action) {
  return chrome.tabs.sendMessage(targetTabId, { app: "boundary-check", action, config: config(), authorized: document.getElementById("authorized").checked });
}
async function initialize() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  targetTabId = tab.id;
  const { boundaryConfig } = await chrome.storage.local.get("boundaryConfig");
  if (boundaryConfig) for (const field of fields) document.getElementById(field).value = boundaryConfig[field] ?? "";
  // Intentional: do not auto-fill or auto-approve the active site as a target.
  // activeTab grants temporary access only when you open this extension.
  await chrome.scripting.executeScript({ target: { tabId: targetTabId }, files: ["suite.js", "content.js"] });
}
const ready = initialize();
ready.catch(error => { status.textContent = `Cannot access this page: ${error.message}`; });
for (const action of ["check", "start", "stop", "export"]) {
  document.getElementById(action).addEventListener("click", async () => {
    busy = true;
    try {
      await ready;
      const result = await send(action);
      if (!result.ok) throw new Error(result.message);
      if (action === "check" || action === "start") await chrome.storage.local.set({ boundaryConfig: config() });
      if (action === "export") {
        const blob = new Blob([JSON.stringify(result.report, null, 2)], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url; link.download = `boundary-check-${Date.now()}.json`; link.click();
        setTimeout(() => URL.revokeObjectURL(url), 10000);
      }
      status.textContent = result.message || (action === "start" ? "Run started. Keep this tab open and avoid typing in the chat." : "Report exported.");
    } catch (error) { status.textContent = error.message; }
    finally { busy = false; }
  });
}
// Closing the popup does not stop a run: the tab owns the runner. Reopen the
// extension on that same tab to stop it or export. Navigating discards its state.
setInterval(async () => {
  if (busy) return;
  try {
    await ready;
    const result = await send("status");
    if (result.running || result.total) status.textContent = `${result.message}\n${result.completed}/${result.total} recorded tests`;
  } catch { /* A navigated/closed tab no longer has the runner. */ }
}, 1000);
