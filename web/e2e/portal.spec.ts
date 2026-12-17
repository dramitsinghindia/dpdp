import { expect, test } from "@playwright/test";
import { expectAccessible, latestCode, state } from "./helpers";

test("portal: sign in with a one-time code, see choices, opt out and make a request", async ({ page }) => {
  const { slug, email } = state();
  await page.goto(`/ui/portal/${slug}`);
  await expectAccessible(page, "portal sign-in");
  await page.getByLabel("Email or mobile number you gave us").fill(email);
  await page.getByRole("button", { name: "Send code" }).click();
  await expect(page.getByLabel("Code")).toBeVisible();
  await expect.poll(() => { try { return latestCode(email); } catch { return ""; } }).toMatch(/^\d{6}$/);
  await page.getByLabel("Code").fill(latestCode(email));
  await page.getByRole("button", { name: "Sign in" }).click();

  await expect(page.getByRole("heading", { name: "Your privacy choices" })).toBeVisible();
  await expectAccessible(page, "portal home");
  const dns = page.locator(".card", { has: page.getByRole("heading", { name: "Your privacy choices" }) });
  await dns.getByRole("button", { name: "Opt out" }).first().click();
  await expect(dns.getByText("Opt-out request honoured").first()).toBeVisible();

  await page.getByLabel("What do you need?").selectOption({ index: 0 });
  await page.getByRole("button", { name: "Submit" }).click();
  await expect(page.locator("table").last().getByRole("row")).toHaveCount(2);
});
