import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { viteSingleFile } from "vite-plugin-singlefile";

// One self-contained HTML file: the Python side embeds run data into it and
// pins the inline script with a CSP hash, so the report works offline.
export default defineConfig({
  plugins: [react(), tailwindcss(), viteSingleFile()],
  build: { outDir: "../badtoken/assets/hydra", emptyOutDir: true, target: "es2020", modulePreload: false },
  server: { proxy: { "/api": "http://127.0.0.1:8765" } },
});
