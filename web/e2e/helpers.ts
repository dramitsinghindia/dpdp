import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import AxeBuilder from "@axe-core/playwright";
import { expect, type Page } from "@playwright/test";
import { STATE } from "./global-setup";

export const state = () => JSON.parse(readFileSync(STATE, "utf8")) as { key: string; slug: string; email: string; incident: string };

export async function signIn(page: Page) {
  await page.goto("/ui/console");
  await page.getByLabel(/use an API key/i).fill(state().key);
  await page.getByRole("button", { name: "Use key" }).click();
  await expect(page.getByRole("heading", { name: "Compliance overview" })).toBeVisible();
}

/** WCAG 2.1 A and AA rules from axe-core. Any violation fails the test with the rule, the impact and the elements. */
export async function expectAccessible(page: Page, label: string) {
  const r = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const found = r.violations.map((v) => `${v.id} (${v.impact}): ${v.help}\n    ${v.nodes.slice(0, 5).map((n) => n.target.join(" ")).join("\n    ")}`);
  expect(found, `${label}: accessibility violations`).toEqual([]);
}

/** The newest sign-in code sent to `to`, read from the file outbox the server writes to in tests. */
export function latestCode(to: string): string {
  const dir = process.env.DPDP_OUTBOX_DIR ?? "/tmp/dpdp-e2e-outbox";
  const files = readdirSync(dir).filter((f) => f.includes("-otp")).sort().reverse();
  for (const f of files) {
    const m = JSON.parse(readFileSync(path.join(dir, f), "utf8"));
    if (m.to === to) return /\b(\d{6})\b/.exec(m.body)![1];
  }
  throw new Error(`no code sent to ${to}`);
}
