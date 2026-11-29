# HYDRA Live

Persistent browser-native assessments for explicitly authorized chatbot applications.

Read the [setup, architecture, compatibility and limitations](../docs/HYDRA_LIVE.md). Build with `npm ci` and `npm run build`, then load `dist/` as an unpacked extension in Chrome or Edge.

The main dashboard is packaged from the existing committed frontend bundle. No separate dashboard implementation or external scripts are downloaded.

The original Boundary Check remains in `legacy/`; its regression tests (`npm test`) run against `legacy/` directly.
