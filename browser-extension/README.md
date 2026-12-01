# HYDRA Live

Persistent browser-native assessments for explicitly authorized chatbot applications.

Read the [setup and architecture](../docs/HYDRA_LIVE.md) and the [lifecycle, compatibility and limitations](../docs/HYDRA_LIVE_COMPATIBILITY.md).

Source layout: `src/content/` is the injected adapter (built separately as one IIFE by `vite.content.config.ts`), `src/lib/` holds pure, unit-tested logic shared with the panel, `src/panel/` holds panel helpers, and `src/worker.ts` owns the backend transport. Build with `npm ci` and `npm run build`, then load `dist/` as an unpacked extension in Chrome or Edge.

The main dashboard is packaged from the existing committed frontend bundle. No separate dashboard implementation or external scripts are downloaded.

The original Boundary Check remains in `legacy/`; its regression tests run against `legacy/` directly, alongside the lifecycle unit tests (`npm test`). If PowerShell blocks `npm.ps1`, use `npm.cmd`.
