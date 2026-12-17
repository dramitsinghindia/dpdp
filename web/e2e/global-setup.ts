import { execFileSync } from "node:child_process";
import { mkdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { FullConfig } from "@playwright/test";

const here = path.dirname(fileURLToPath(import.meta.url));
export const STATE = path.join(here, ".state.json");

// A fresh tenant per run, filled with demo data across every law (scripts/e2e_setup.py).
export default async function globalSetup(config: FullConfig) {
  const base = config.projects[0].use.baseURL!;
  mkdirSync(process.env.DPDP_OUTBOX_DIR ?? "/tmp/dpdp-e2e-outbox", { recursive: true });
  execFileSync(process.env.PYTHON ?? "python", ["scripts/e2e_setup.py", "--platform", base, "--out", STATE],
    { cwd: path.join(here, "..", ".."), stdio: "inherit", env: { ...process.env, DPDP_OWNER_DSN: process.env.DPDP_OWNER_DSN ?? "postgresql://postgres@localhost/dpdp" } });
}
