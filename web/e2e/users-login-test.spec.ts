import { expect, test } from "@playwright/test";

import {
  blackBox,
  grayBox,
  newPage,
  openAsAdmin,
  sender,
  shots,
  tarGz,
  watchCsp,
} from "./helpers.ts";

// Signs in for real to the test application (tests/targets/shop), next to the
// scan that users-black-box.spec.ts started. Its password is no secret. Then a
// scan signs in as that user, and users-shop.spec.ts checks how it ended.
watchCsp();

const right = 'Cor&rect "h0rse" +1%';
const mistaken = "Not-The-Right-One-7";

test("a login test says why it fails, and passes with the right password", async ({ browser }) => {
  test.setTimeout(300_000);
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

  // New scan needs a passed test, and can run it.
  await page.goto(`/projects/shop/scans/new?target=${found[0]?.id ?? ""}`);
  await page.getByRole("radio", { name: "Gray box" }).check();
  const launch = page.getByRole("button", { name: "Launch scan" });
  await expect(page.getByText("Not tested since the last change.")).toBeVisible();
  await expect(launch).toBeDisabled();
  await shots(page, "scan-new-gray-not-tested");
  await page.getByRole("button", { name: "Test login" }).click();
  await panel.getByRole("button", { name: "Close", exact: true }).last().click(ended);
  await expect(panel).toHaveCount(0);
  await page.getByRole("radio", { name: "Full" }).check();
  await expect(launch).toBeDisabled();
  await page.getByRole("checkbox", { name: /delete data of Customer in localhost/ }).check();
  await expect(launch).toBeEnabled();
  await shots(page, "scan-new-gray-full");
  await page.getByRole("radio", { name: "Passive" }).check();
  await launch.click();
  await expect(page.getByRole("heading", { name: "Scan #2" })).toBeVisible();
  grayBox.scan = page.url().split("/").pop() ?? "";
  await expect(page.getByRole("region", { name: "ZAP" })).toContainText(
    "Sign in, crawl and passive scan",
  );
  await page.goto(`/projects/shop/targets/${found[0]?.id ?? ""}`);
  await expect(row).toContainText("In use · scan #2");
  await expect(page.getByRole("button", { name: "Edit Customer" })).toBeDisabled();
  await shots(page, "target-in-use");
  const { test_users: list } = await send<{ test_users: { id: string }[] }>("GET", users, 200);
  expect(await send("DELETE", `${users}/${list[0]?.id ?? ""}`, 409)).toEqual({
    error: "test_user_in_use",
  });

  // The code and the target together. ZAP waits for its turn, and nothing else
  // needs its results, so it is cancelled.
  await page.goto(`/projects/shop/scans/new?target=${found[0]?.id ?? ""}`);
  await page.getByRole("radio", { name: "White box" }).check();
  await expect(page.getByLabel("Sign in as")).toHaveValue("");
  await expect(launch).toBeDisabled();
  await shots(page, "scan-new-white-empty");
  await page.getByLabel("Source archive").setInputFiles({
    name: "shop.tar.gz",
    mimeType: "application/gzip",
    buffer: tarGz({ "shop/app.js": "module.exports = (a) => eval(a);\n" }),
  });
  await expect(launch).toBeEnabled({ timeout: 30_000 });
  await page.getByRole("radio", { name: "Full" }).check();
  await page.getByRole("checkbox", { name: /change data in localhost/ }).check();
  await shots(page, "scan-new-white-full");
  await page.getByRole("radio", { name: "Passive" }).check();
  await launch.click();
  await expect(page.getByRole("heading", { name: "Scan #3" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Opengrep" })).toBeVisible();
  const zap = page.getByRole("region", { name: "ZAP" });
  await expect(zap).toContainText("Queued");
  await shots(page, "scan-white-box");
  await page.getByRole("button", { name: "Cancel scan" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Cancel scan" }).click();
  await expect(zap).toContainText("Cancelled");
  await page.goto("/projects/shop/scans?mode=white_box");
  await expect(page.getByRole("row").filter({ hasText: "#3" })).toContainText("shop.tar.gz");
  await shots(page, "scans-white-box");
  expect(leaks).toEqual([]);
  await page.context().close();
});
