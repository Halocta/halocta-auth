import { thirdPartyNotices } from "./third-party.mjs";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { fileURLToPath } from "node:url";
import { readFileSync } from "node:fs";

export default defineConfig(({ mode }) => ({
  publicDir: fileURLToPath(new URL("../internal/brand/assets/", import.meta.url)),
  plugins: [react(), tailwindcss(), thirdPartyNotices(), mode === "design-preview" && {
    name: "halocta-design-preview",
    generateBundle() {
      this.emitFile({
        type: "asset",
        fileName: "Halocta-Prototype.html",
        source: readFileSync(new URL("../Halocta-Prototype.html", import.meta.url)),
      });
    },
  }],
  build: { rollupOptions: { input: { main: fileURLToPath(new URL("./index.html", import.meta.url)), setup: fileURLToPath(new URL("./setup.html", import.meta.url)) } } },
  server: {
    port: 5173,
    proxy: {
      "/v1": "http://127.0.0.1:8480",
    },
  },
}));
