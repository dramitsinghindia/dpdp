// Screenshots for the documentation, taken from a running platform with demo data (all of it fictitious).
//
//   1. Start the platform and create an empty tenant (docs/getting-started/install.md).
//   2. python scripts/seed_demo.py --platform http://localhost:8000 --api-key <key> --all-laws
//   3. Record a consent for a portal user with the email priya.demo@example.com (POST /v1/consent).
//   4. cd web && SHOT_BASE=http://localhost:8000 SHOT_KEY=<key> SHOT_SLUG=<slug> SHOT_OTP_CMD="<prints the outbox>" \
//        node scripts/screenshots.mjs
//
// Writes PNG files to docs/assets/screenshots/.
import { execSync } from "node:child_process";
import { mkdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";

const here = path.dirname(fileURLToPath(import.meta.url));
const out = path.resolve(here, "../../docs/assets/screenshots");
const base = process.env.SHOT_BASE ?? "http://localhost:8000";
const key = process.env.SHOT_KEY;
const slug = process.env.SHOT_SLUG ?? "acme";
const portalEmail = process.env.SHOT_PORTAL_EMAIL ?? "priya.demo@example.com";
if (!key) throw new Error("set SHOT_KEY to the demo tenant's admin API key");
mkdirSync(out, { recursive: true });

const api = async (p) => {
  const r = await fetch(base + p, { headers: { Authorization: `Bearer ${key}` } });
  if (!r.ok) throw new Error(`${p}: ${r.status}`);
  return r.json();
};

function latestCode(to) {
  const text = execSync(process.env.SHOT_OTP_CMD, { encoding: "utf8" });
  const sent = Array.from(text.matchAll(/\{[^{}]*"template":\s*"otp"[^{}]*\}/g), (m) => JSON.parse(m[0])).filter((m) => m.to === to);
  if (!sent.length) throw new Error(`no code sent to ${to}`);
  return /\b(\d{6})\b/.exec(sent[sent.length - 1].body)[1];
}

const browser = await chromium.launch();
const ctx = await browser.newContext({ viewport: { width: 1360, height: 860 }, deviceScaleFactor: 1, colorScheme: "light" });
const page = await ctx.newPage();

async function shot(name, { full = false, maxHeight = 1500 } = {}) {
  await page.waitForLoadState("networkidle");
  await page.waitForTimeout(300);
  const h = await page.evaluate(() => document.documentElement.scrollHeight);
  const clip = full ? { x: 0, y: 0, width: 1360, height: Math.min(h, maxHeight) } : undefined;
  await page.screenshot({ path: path.join(out, `${name}.png`), clip, fullPage: full });
  console.log(`  ${name}.png`);
}

// Console
await page.goto(base + "/ui/console");
await shot("console-sign-in");
await page.getByLabel(/use an API key/i).fill(key);
await page.getByRole("button", { name: "Use key" }).click();
await page.getByRole("heading", { name: "Compliance overview" }).waitFor();
await shot("console-compliance-overview", { full: true, maxHeight: 1700 });

const requests = await api("/v1/rights/requests");
const breaches = await api("/v1/breaches");
const pages = [
  ["activity", "console-activity-dashboard"],
  ["requests", "console-rights-requests"],
  [`requests/${(requests.find((r) => r.type === "portability") ?? requests[0]).request_id}`, "console-rights-request-detail"],
  ["breaches", "console-breaches"],
  [`breaches/${(breaches.find((b) => !b.is_drill) ?? breaches[0]).incident_id}`, "console-breach-detail"],
  ["consent", "console-consent-notices"],
  ["erasure", "console-retention-erasure"],
  ["inventory", "console-data-map"],
  ["vendors", "console-processors"],
  ["governance", "console-governance"],
  ["audit", "console-audit"],
  ["laws", "console-laws"],
  ["security", "console-cyber-security"],
  ["keys", "console-api-keys"],
];
for (const [route, name] of pages) {
  await page.goto(`${base}/ui/console/${route}`);
  await page.locator("main h1, main h2").first().waitFor();
  await shot(name, { full: true });
}

// Self-service portal, as a Data Principal
await page.goto(`${base}/ui/portal/${slug}`);
await page.getByLabel("Email or mobile number you gave us").waitFor();
await shot("portal-sign-in");
await page.getByLabel("Email or mobile number you gave us").fill(portalEmail);
await page.getByRole("button", { name: "Send code" }).click();
await page.getByLabel("Code").waitFor();
let code = "";
for (let i = 0; i < 20 && !code; i++) {
  try { code = latestCode(portalEmail); } catch { await page.waitForTimeout(500); }
}
await page.getByLabel("Code").fill(code);
await page.getByRole("button", { name: "Sign in" }).click();
await page.getByRole("heading", { name: "Your privacy choices" }).waitFor();
await shot("portal-choices", { full: true, maxHeight: 1800 });

await browser.close();
console.log(`wrote screenshots to ${out}`);
