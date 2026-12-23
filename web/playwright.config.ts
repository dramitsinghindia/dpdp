import { defineConfig } from "@playwright/test";

// Browser tests run against the real API and a real PostgreSQL. `npm run e2e` starts the server itself;
// set E2E_BASE_URL to test one that is already running. See docs/development.md.
const port = Number(process.env.E2E_PORT ?? 8092);
const base = process.env.E2E_BASE_URL ?? `http://localhost:${port}`;
export const OUTBOX = process.env.DPDP_OUTBOX_DIR ?? "/tmp/dpdp-e2e-outbox";

export default defineConfig({
  testDir: "e2e",
  globalSetup: "./e2e/global-setup.ts",
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
  use: { baseURL: base, trace: "off", screenshot: "only-on-failure", ignoreHTTPSErrors: process.env.E2E_INSECURE === "1" },
  webServer: process.env.E2E_BASE_URL ? undefined : {
    command: `python -m uvicorn dpdp.main:app --port ${port}`,
    cwd: "..",
    url: `${base}/healthz`,
    reuseExistingServer: !process.env.CI,
    timeout: 60_000,
    env: { DPDP_OUTBOX_DIR: OUTBOX, DPDP_ENV: process.env.DPDP_ENV ?? "test" },
  },
});
