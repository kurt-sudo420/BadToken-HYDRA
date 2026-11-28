import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { viteSingleFile } from "vite-plugin-singlefile";
import { readFileSync } from "node:fs";

const version = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8")).version;

// One self-contained HTML file: the Python side embeds run data into it and
// pins the inline script with a CSP hash, so the report works offline.
export default defineConfig({
  plugins: [react(), tailwindcss(), viteSingleFile()],
  define: { __APP_VERSION__: JSON.stringify(version) },
  build: { outDir: "../badtoken/assets/hydra", emptyOutDir: true, target: "es2020", modulePreload: false },
  server: { proxy: { "/api": "http://127.0.0.1:8765" } },
});
