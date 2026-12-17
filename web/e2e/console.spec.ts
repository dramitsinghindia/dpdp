import { expect, test } from "@playwright/test";
import { expectAccessible, signIn, state } from "./helpers";

test.beforeEach(async ({ page }) => { await signIn(page); });

test("compliance overview scores every enabled law and links to fixes", async ({ page }) => {
  for (const law of ["Digital Personal Data Protection", "General Data Protection Regulation", "California Consumer Privacy", "CERT-In Directions", "Protected systems under section 70"]) {
    await expect(page.getByRole("region", { name: new RegExp(law, "i") }).first()).toBeVisible();
  }
  await expect(page.getByRole("meter").first()).toHaveAttribute("aria-valuenow", /\d+/);
  // the s.70 pack leaves the Financial Advisor seat empty in the demo data, so it is listed as a failing check
  await expect(page.getByText(/Financial Advisor.*appointed/i).first()).toBeVisible();
  await expect(page.getByRole("heading", { name: /coming up/i })).toBeVisible();
  await expectAccessible(page, "overview");
});

test("rights requests: list, filter and open one", async ({ page }) => {
  await page.getByRole("link", { name: "Rights & grievances" }).click();
  await expect(page.getByRole("heading", { name: "Rights requests and grievances" })).toBeVisible();
  await expect(page.getByRole("cell", { name: "portability" })).toBeVisible();
  await expectAccessible(page, "requests");
  await page.getByRole("row", { name: /portability/ }).getByRole("link").click();
  await expect(page.getByText(/extended/i).first()).toBeVisible();
  await expectAccessible(page, "request detail");
});

test("breaches: record an incident with CERT-In and NCIIPC duties", async ({ page }) => {
  await page.getByRole("link", { name: "Breaches" }).click();
  await expect(page.getByRole("cell", { name: state().incident })).toBeVisible();
  await expectAccessible(page, "breaches");
  await page.getByLabel("Title").fill("E2E: phishing on payroll mailbox");
  await page.getByLabel("Nature").selectOption("unauthorised_access");
  await page.getByLabel(/CERT-In incident type/).selectOption({ index: 3 });
  await page.getByLabel(/Protected system affected/).selectOption("core-banking");
  await page.getByRole("button", { name: /Record incident/ }).click();
  await expect(page.getByRole("heading", { name: /phishing on payroll mailbox/ })).toBeVisible();
  for (const who of ["cert_in", "it_act_70"]) await expect(page.getByRole("cell", { name: who, exact: true }).first()).toBeVisible();
  await expectAccessible(page, "breach detail");
});

for (const [link, heading] of [["Laws (GDPR, CCPA…)", /laws/i], ["Cyber security (CERT-In)", /cyber security/i],
  ["Consent & notices", /consent/i], ["Activity dashboard", /dashboard|activity/i], ["Processors", /processor/i]] as const) {
  test(`${link} page loads and is accessible`, async ({ page }) => {
    await page.getByRole("link", { name: link }).click();
    await expect(page.getByRole("heading", { name: heading }).first()).toBeVisible();
    await page.waitForLoadState("networkidle");
    await expectAccessible(page, link);
  });
}
