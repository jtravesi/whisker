import { expect, test } from "@playwright/test";

import { blackBox, newPage, openAsAdmin, sender, shot, watchCsp } from "./helpers.ts";

// Starts a real scan of the test application (tests/targets/shop), which
// scope-gateway reaches as this computer. It runs while the next files do
// their tests, and users-shop.spec.ts checks how it ended.
watchCsp();

test("a scan of a target starts from New scan", async ({ browser }) => {
  const page = await newPage(browser);
  await openAsAdmin(page);
  const send = await sender(page);

  const project = await send<{ id: string }>("POST", "/api/v1/projects", 201, { name: "shop" });
  const base = `/api/v1/projects/${project.id}`;
  const target = await send<{ id: string; version: number }>("POST", `${base}/targets`, 201, {
    name: "shop",
    start_url: "http://localhost:8000/",
    hosts: [{ host: "localhost", port: 8000 }],
    sign_in_hosts: [],
    allowed_paths: [],
    excluded_paths: ["/logout"],
    max_requests_per_second: 50,
    accept_invalid_certificates: false,
  });
  const launch = { mode: "black_box", target_id: target.id, tools: ["zap"] };

  // Neither the authorisation nor the address are there yet.
  expect(await send("POST", `${base}/scans`, 409, launch)).toEqual({
    error: "target_not_authorised",
  });
  await page.goto("/projects/shop/targets");
  await expect(page.getByRole("row").filter({ hasText: "shop" })).toContainText("Never scanned");
  await page.getByRole("button", { name: "More actions for shop" }).click();
  await page.getByRole("menuitem", { name: "New scan with this target" }).click();
  await expect(page.getByRole("radio", { name: "Black box" })).toBeChecked();
  const launchButton = page.getByRole("button", { name: "Launch scan" });
  await expect(page.getByText("Authorisation not recorded.")).toBeVisible();
  await expect(launchButton).toBeDisabled();
  await page.getByRole("button", { name: "Record authorisation" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("checkbox").check();
  await dialog.getByLabel("Reference · optional").fill("Our own test application");
  await dialog.getByRole("button", { name: "Record authorisation" }).click();
  await expect(page.getByText("reference Our own test application")).toBeVisible();
  await expect(page.getByText(/^Waiting for an admin\./)).toBeVisible();
  await expect(launchButton).toBeDisabled();
  await shot(page, "scan-new-waiting");
  expect(await send("POST", `${base}/scans`, 409, launch)).toEqual({
    error: "address_not_approved",
  });
  const { pending } = await send<{ pending: { id: string }[] }>(
    "GET",
    `/api/v1/private-addresses?target_id=${target.id}`,
    200,
  );
  for (const { id } of pending) await send("POST", `/api/v1/private-addresses/${id}/approve`, 200);

  await page.reload();
  await expect(launchButton).toBeEnabled();
  await page.getByRole("radio", { name: "Full" }).check();
  await expect(launchButton).toBeDisabled();
  await page.getByRole("checkbox", { name: /can change data in localhost/ }).check();
  await expect(launchButton).toBeEnabled();
  await shot(page, "scan-new-full");
  await page.getByRole("radio", { name: "Passive" }).check();
  await launchButton.click();
  await expect(page.getByRole("heading", { name: "Scan #1" })).toBeVisible();
  await expect(page.getByRole("region", { name: "ZAP" })).toContainText("Crawl and passive scan");
  blackBox.project = project.id;
  blackBox.scan = page.url().split("/").pop() ?? "";
  expect(await send("DELETE", `${base}/targets/${target.id}`, 409)).toEqual({
    error: "target_in_use",
  });
  await page.context().close();
});
