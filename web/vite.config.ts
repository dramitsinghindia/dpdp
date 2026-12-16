import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Built into the Python package and served by FastAPI at /ui (no CDN, no external fonts or telemetry).
export default defineConfig({
  base: "/ui/",
  plugins: [react()],
  build: { outDir: "../dpdp/static/ui", emptyOutDir: true, sourcemap: false },
  server: { proxy: { "/v1": "http://localhost:8000" } },
});
