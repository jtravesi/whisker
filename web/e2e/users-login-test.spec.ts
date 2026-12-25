import { expect, test, type Page } from "@playwright/test";

import { blackBox, newPage, openAsAdmin, sender, shot, watchCsp } from "./helpers.ts";

// Signs in for real to the test application (tests/targets/shop), next to the
// scan that users-black-box.spec.ts started. Its password is no secret.
watchCsp();

const right = 'Cor&rect "h0rse" +1%';
const mistaken = "Not-The-Right-One-7";

/** A screenshot of the window in each theme. */
async function shots(page: Page, name: string) {
  for (const theme of ["light", "dark"]) {
    await page.evaluate((t) => (document.documentElement.dataset.theme = t), theme);
    await shot(page, `${name}-${theme}`);
  }
}

test("a login test says why it fails, and passes with the right password", async ({ browser }) => {
  test.setTimeout(240_000);
  const page = await newPage(browser);
  await openAsAdmin(page);
  const send = await sender(page);
  const targets = `/api/v1/projects/${blackBox.project}/targets`;
  const { targets: found } = await send<{ targets: { id: string }[] }>("GET", targets, 200);
  const users = `${targets}/${found[0]?.id ?? ""}/test-users`;
  const ended = { timeout: 100_000 };
  // Nothing that the API answers has a password.
  const leaks: string[] = [];
  page.on("response", async (r) => {
    if (!r.url().includes("/api/")) return;
    const text = await r.text().catch(() => "");
    if (text.includes(mistaken) || text.includes("h0rse")) leaks.push(r.url());
  });

  await page.goto(`/projects/shop/targets/${found[0]?.id ?? ""}/test-users/new`);
  await page.getByLabel("Name", { exact: true }).fill("Customer");
  await page.getByLabel("User name").fill("e2e-customer");
  await page.getByLabel("Password").fill(mistaken);
  await page.getByLabel("Login page URL").fill("http://localhost:8000/login");
  await shots(page, "login-test-form");
  await page.getByRole("button", { name: "Save and test login" }).click();

  const panel = page.getByRole("dialog", { name: "Login test · Customer" });
  await expect(panel.getByText(/stops at 3:00/)).toBeVisible();
  await shots(page, "login-test-running");
  await expect(panel.getByRole("alert")).toContainText(
    "The page answered “Invalid user name or password”",
    ended,
  );
  const picture = panel.getByRole("img", { name: "The last page of the login test" });
  await expect
    .poll(() => picture.evaluate((img: HTMLImageElement) => img.naturalWidth))
    .toBeGreaterThan(100);
  await shots(page, "login-test-failed");
  const src = (await picture.getAttribute("src")) ?? "";
  const res = await page.request.get(src);
  expect(res.headers()["content-type"]).toBe("image/png");
  await page.keyboard.press("Escape");
  await expect(panel).toHaveCount(0);
  const row = page.getByRole("row").filter({ hasText: "Customer" });
  await expect(row).toContainText("Login test failed");
  await shots(page, "login-test-list");

  // The last result is there without signing in again.
  await row.getByRole("button", { name: /login test of Customer$/ }).click();
  await panel.getByRole("button", { name: "Replace credentials" }).click();
  await page.getByLabel("Password").fill(right);
  await page.getByRole("button", { name: "Save and test login" }).click();
  await expect(panel.getByText("Signed in.")).toBeVisible(ended);
  await expect(panel.getByRole("cell", { name: "http://localhost:8000/login" })).toBeVisible();
  await shots(page, "login-test-passed");
  // The picture went away with the test that it was of.
  expect((await page.request.get(src)).status()).toBe(404);

  // Cancelled while its browser runs: as if it had never been tested.
  await panel.getByRole("button", { name: "Test again" }).click();
  await expect(panel.getByText(/stops at 3:00/)).toBeVisible({ timeout: 30_000 });
  await panel.getByRole("button", { name: "Cancel test" }).click();
  await expect(panel).toHaveCount(0);
  await expect(row).toContainText("Not tested");

  const { test_users: list } = await send<{ test_users: { id: string }[] }>("GET", users, 200);
  await send("DELETE", `${users}/${list[0]?.id ?? ""}`, 204);
  expect(leaks).toEqual([]);
  await page.context().close();
});
