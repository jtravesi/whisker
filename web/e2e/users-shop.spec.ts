import { expect, test } from "@playwright/test";

import {
  blackBox,
  grayBox,
  newPage,
  openAsAdmin,
  sender,
  shot,
  shots,
  watchCsp,
} from "./helpers.ts";

// How the scans of users-black-box.spec.ts and users-login-test.spec.ts ended.
// It deletes its project, so
// that users-targets.spec.ts finds no private address.
watchCsp();

test("the scan of a target finds its flaws and stays in its scope", async ({ browser }) => {
  test.setTimeout(420_000);
  const page = await newPage(browser);
  await openAsAdmin(page);
  const send = await sender(page);
  const base = `/api/v1/projects/${blackBox.project}`;
  const scanPath = `${base}/scans/${blackBox.scan}`;

  interface Scan {
    status: string;
    jobs: { fail_reason?: string; urls: number; requests: { sent: number; blocked: number } }[];
  }
  await expect
    .poll(async () => (await send<Scan>("GET", scanPath, 200)).status, {
      timeout: 220_000,
      intervals: [1000],
    })
    .toMatch(/done|failed/);
  const scan = await send<Scan>("GET", scanPath, 200);
  expect(scan, JSON.stringify(scan.jobs)).toMatchObject({ status: "done" });
  expect(scan.jobs[0]?.urls).toBeGreaterThan(4);
  expect(scan.jobs[0]?.requests.sent).toBeGreaterThan(4);

  const blocked = await send<{ requests: { url: string; reason: string }[]; total: number }>(
    "GET",
    `${scanPath}/blocked-requests`,
    200,
  );
  // The browser sends the form, which a passive scan must not do.
  expect(blocked.requests).toContainEqual(
    expect.objectContaining({ url: "http://localhost:8000/review", reason: "method_not_allowed" }),
  );
  expect(scan.jobs[0]?.requests.blocked).toBeGreaterThanOrEqual(blocked.total);

  await page.goto("/projects/shop/targets");
  await expect(page.getByRole("link", { name: "#3" })).toBeVisible();
  await page.getByRole("link", { name: "shop", exact: true }).last().click();
  await expect(page.getByRole("row").filter({ hasText: "#1" })).toContainText("Passive");
  await shot(page, "target-scans");
  await page.goto("/projects/shop/scans?mode=sast");
  await expect(page.getByText("No scans match these filters")).toBeVisible();
  await page.goto("/projects/shop/scans?mode=black_box");
  const row = page.getByRole("row").filter({ hasText: "#1" });
  await expect(row).toContainText("Black box");
  await row.getByRole("link", { name: "#1" }).click();
  await expect(page.getByRole("region", { name: "ZAP" })).toContainText("Done");
  await expect(page.getByText("✓ Passive scan")).toBeVisible();
  const list = page.getByRole("region", { name: /^Blocked requests/ });
  const review = list.getByRole("row").filter({ hasText: "http://localhost:8000/review" });
  await list.getByLabel("Reason").selectOption("Method not allowed in a passive scan");
  await expect(review).toContainText("POST");
  await shot(page, "scan-black-box");
  await page.getByRole("button", { name: "View findings" }).click();
  await page.getByRole("link", { name: "Missing Content-Security-Policy header" }).click();
  const location = page.getByRole("region", { name: "Location · HTTP" });
  await expect(location).toContainText("http://localhost:8000/");
  await expect(location.getByLabel("Evidence response")).toContainText("HTTP/1.1 200");
  await expect(page.getByRole("region", { name: /^Affected URLs · / })).toContainText(
    "http://localhost:8000/",
  );
  await shot(page, "finding-black-box");

  await page.goto("/projects/shop/overview");
  const modes = page.getByRole("region", { name: "Open by scan mode" });
  await expect(modes.getByRole("link", { name: /^Black box/ })).toBeVisible();
  await expect(modes.getByRole("link", { name: /^SAST only/ })).toHaveCount(0);
  await modes.getByRole("link", { name: /^Black box/ }).click();
  await expect(page).toHaveURL(/mode=black_box/);
  await expect(page.getByText("Missing Content-Security-Policy header")).toBeVisible();

  // The same signed in: what only the test user can reach is found as them.
  await page.goto(`/projects/shop/scans/${grayBox.scan}`);
  const zap = page.getByRole("region", { name: "ZAP" });
  await expect(zap).toContainText("Signed in until the end", { timeout: 200_000 });
  await expect(page.getByText("✓ Signing in")).toBeVisible();
  await shots(page, "scan-gray-box");
  interface Found {
    vulnerabilities: { id: string; title: string; found_as: { test_user?: string }[] }[];
  }
  const found = await send<Found>("GET", `${base}/vulnerabilities?found_as=user:Customer`, 200);
  const only = found.vulnerabilities.find(
    (v) => v.found_as.length === 1 && v.found_as[0]?.test_user === "Customer",
  );
  expect(only?.title, JSON.stringify(found.vulnerabilities)).toBe(
    "Private IP address in a response",
  );
  await page.goto("/projects/shop/findings");
  await expect(page.getByRole("columnheader", { name: "Found as" })).toBeVisible();
  await shots(page, "findings-found-as");
  await page.getByRole("button", { name: /^Found as/ }).click();
  await page.getByRole("checkbox", { name: "Customer" }).check();
  await expect(page).toHaveURL(/found_as=user%3ACustomer/);
  await page.goto(`/projects/shop/findings/${only?.id ?? ""}`);
  await expect(page.getByLabel("Evidence request")).toContainText("Cookie: session=[hidden]");
  await expect(page.getByText(/^whisker replaced the test user’s credentials/)).toBeVisible();
  await shots(page, "finding-gray-box");
  await page.goto("/projects/shop/scans");
  await expect(page.getByRole("row").filter({ hasText: "#2" })).toContainText("as Customer");
  await shot(page, "scans-gray-box");
  await page.goto("/projects/shop/overview");
  await expect(modes.getByText(/^A vulnerability found in several modes/)).toBeVisible();
  await shot(page, "overview-gray-box");

  await send("POST", `${base}/archive`, 200);
  await send("DELETE", `${base}?confirm_name=shop`, 204);
  await page.context().close();
});
