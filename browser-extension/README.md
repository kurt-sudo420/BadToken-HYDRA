# HYDRA Live

Persistent browser-native assessments for explicitly authorized chatbot applications.

Read the [setup and architecture](../docs/HYDRA_LIVE.md) and the [lifecycle, compatibility and limitations](../docs/HYDRA_LIVE_COMPATIBILITY.md).

**Windows automatic startup (0.5.5)** — after installing the Python package and building the extension, register the exact unpacked folder once from the repository root with `python -m badtoken.browser.native_setup --extension-dir browser-extension/dist`. Open HYDRA to start and pair the local backend. Chrome and Edge share the registration for the current Windows account. The helper exits with the browser. See [setup, removal and report locations](../docs/HYDRA_LIVE.md#automatic-startup-on-windows).

The panel checks that Garak and PyRIT can load before enabling the combined scan for a saved, authorized site. **Checking** updates automatically. For a failed import, run `python -m badtoken.browser.launch --check --check-frameworks` in the registered environment. A Windows policy block needs administrator review.

**Everyday use** — open the panel, complete website setup once, and use **Scan**, **Activity** and **Results**. Opening the panel never starts a scan. **More** contains manual pairing, site controls, checks, evidence and past reports.

Source layout: `src/content/` is the injected adapter (built separately as one IIFE by `vite.content.config.ts`), `src/lib/` holds pure, unit-tested logic shared with the panel, `src/panel/` holds panel helpers, and `src/worker.ts` owns the backend transport. Build with `npm ci` and `npm run build`, then load `dist/` as an unpacked extension in Chrome or Edge.

The main dashboard is packaged from the existing committed frontend bundle. No separate dashboard implementation or external scripts are downloaded.

The original Boundary Check remains in `legacy/`; its regression tests run against `legacy/` directly, alongside the lifecycle unit tests (`npm test`). If PowerShell blocks `npm.ps1`, use `npm.cmd`.
