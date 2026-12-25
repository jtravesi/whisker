import { expect, test, type Page } from "@playwright/test";

import {
  createUser,
  expectWhole,
  firstSignIn,
  newPage,
  openAsAdmin,
  shot,
  watchCsp,
} from "./helpers.ts";

// Targets and private addresses with the real scope-gateway. The name
// portal.internal.example.com only exists in its container
// (docker-compose.e2e.yml). Runs last, with its own project.
test.describe.configure({ mode: "serial", timeout: 120_000 });
watchCsp();

const ADDRESS = "10.20.4.15";
const HOST = "portal.internal.example.com";

let adminPage: Page;
let taniaPage: Page;

/** A screenshot in each theme. */
async function shots(page: Page, name: string) {
  for (const theme of ["dark", "light"]) {
    await page.evaluate((t) => (document.documentElement.dataset.theme = t), theme);
    await shot(page, `${name}-${theme}`);
  }
}

test.beforeAll(async ({ browser }) => {
  adminPage = await newPage(browser);
  taniaPage = await newPage(browser);
  await openAsAdmin(adminPage);
  await firstSignIn(taniaPage, "tania", await createUser(adminPage, "tania", "Tania Gil"));
  const me = (await (await taniaPage.request.get("/api/v1/auth/me")).json()) as {
    csrf_token: string;
  };
  const res = await taniaPage.request.post("/api/v1/projects", {
    headers: { "X-CSRF-Token": me.csrf_token },
    data: { name: "intranet" },
  });
  expect(res.status(), await res.text()).toBe(201);
});

test("a Manager adds a target, and some addresses can never be used", async () => {
  const page = taniaPage;
  // Nothing the API answers to a Manager has the private address.
  const leaks: string[] = [];
  page.on("response", async (r) => {
    if (r.url().includes("/api/") && (await r.text().catch(() => "")).includes(ADDRESS))
      leaks.push(r.url());
  });

  await page.goto("/projects/intranet/targets");
  await expect(page.getByText("No targets yet")).toBeVisible();
  await shots(page, "targets-empty");
  await page.getByRole("button", { name: "Add target" }).first().click();
  await page.getByLabel("Name", { exact: true }).fill("portal");
  await page.getByLabel("Start URL", { exact: true }).fill(`http://${HOST}:8080/`);
  await expect(page.getByLabel("Host", { exact: true }).first()).toHaveValue(HOST);
  // Loopback that is not this computer, metadata, and a service of whisker's own by its name.
  for (const host of ["127.0.0.2", "169.254.169.254", "scope-gateway"]) {
    await page.getByRole("button", { name: "Add host" }).click();
    await page.getByLabel("Host", { exact: true }).last().fill(host);
  }
  await page.getByRole("button", { name: "Save target" }).click();
  await expect(page.getByText("127.0.0.2:8080 can never be scanned.")).toBeVisible();
  await expect(page.getByText("169.254.169.254:8080 can never be scanned.")).toBeVisible();
  await expect(page.getByText(/^scope-gateway:8080 has an address/)).toBeVisible();
  await expect(page.getByText("Fix 3 fields before saving.")).toBeVisible();
  await shots(page, "target-form-errors");

  for (const host of ["127.0.0.2", "169.254.169.254", "scope-gateway"])
    await page.getByRole("button", { name: `Remove host ${host}` }).click();
  await page.getByRole("button", { name: "Add excluded path" }).click();
  await page.getByLabel("Excluded path", { exact: true }).fill("/logout");
  await page.getByRole("button", { name: "Save target" }).click();

  await expect(page.getByRole("heading", { name: "portal" })).toBeVisible();
  await expect(page.getByText("Private address · waiting for an admin")).toBeVisible();
  await expect(page.getByText(`${HOST}:8080 resolves to a private address.`)).toBeVisible();
  await shots(page, "target-page-pending");
  expect(leaks).toEqual([]);
});

test("recording the authorisation, and a wider scope that ends it", async () => {
  const page = taniaPage;
  await page.getByRole("button", { name: "Record authorisation" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("checkbox").check();
  await dialog.getByLabel("Reference · optional").fill("Contract 2027-014");
  await shots(page, "target-authorise");
  await dialog.getByRole("button", { name: "Record authorisation" }).click();
  await expect(page.getByText("Authorisation recorded for portal.")).toBeVisible();
  await expect(page.getByText("Contract 2027-014")).toBeVisible();

  await page.getByRole("button", { name: "Edit" }).click();
  await page.getByRole("button", { name: "Remove excluded path /logout" }).click();
  await expect(page.getByText("This change widens the scope")).toBeVisible();
  await shots(page, "target-form-widened");
  await page.getByRole("button", { name: "Save target" }).click();
  await expect(dialog.getByText("Removed excluded path /logout")).toBeVisible();
  await shots(page, "target-widen-dialog");
  await dialog.getByRole("button", { name: "Save and end authorisation" }).click();
  await expect(page.getByText("Scope changed · record again").first()).toBeVisible();
  await expect(page.getByText(/removed excluded path \/logout/)).toBeVisible();
  await shots(page, "target-page-ended");
});

test("a sign-in host ends the authorisation, and is shown apart from what is scanned", async () => {
  const page = taniaPage;
  const LOGIN = `${HOST}:9443`;
  const dialog = page.getByRole("dialog");
  const panel = page.getByRole("region", { name: "Sign-in hosts · sign-in only" });
  const authorise = async () => {
    await page.getByRole("button", { name: "Record authorisation" }).click();
    await dialog.getByRole("checkbox").check();
    await dialog.getByRole("button", { name: "Record authorisation" }).click();
    await expect(page.getByText("Authorisation recorded for portal.")).toBeVisible();
  };
  await authorise();

  await page.getByRole("button", { name: "Edit" }).click();
  const add = page.getByRole("button", { name: "Add sign-in host" });
  await add.click();
  await page.getByLabel("Sign-in host", { exact: true }).fill(HOST);
  await page.getByLabel("Port", { exact: true }).last().fill("8080");
  await page.getByRole("button", { name: "Save target" }).click();
  await expect(page.getByText(`${HOST}:8080 is already a host of this target.`)).toBeVisible();
  await page.getByLabel("Port", { exact: true }).last().fill("9443");
  await expect(page.getByText("Adding a sign-in host ends the authorisation.")).toBeVisible();
  await expect(panel.getByText(LOGIN)).toBeVisible();
  await shots(page, "target-form-sign-in-host");
  await page.getByRole("button", { name: "Save target" }).click();
  await expect(dialog.getByText(`Added sign-in host ${LOGIN}`)).toBeVisible();
  await dialog.getByRole("button", { name: "Save and end authorisation" }).click();

  await expect(page.getByText("Scope changed · record again").first()).toBeVisible();
  await expect(panel.getByText(LOGIN)).toBeVisible();
  await expect(page.getByText(`${LOGIN} resolves to a private address.`)).toBeVisible();
  await page.getByRole("button", { name: "Record authorisation" }).click();
  await expect(dialog.getByText(LOGIN)).toBeVisible();
  await shots(page, "target-authorise-sign-in-host");
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await authorise();
  await expect(page.getByText("1 host · 1 sign-in host")).toBeVisible();
  await shots(page, "target-page-sign-in-host");

  // Without it the scope is smaller, so the authorisation stays.
  await page.getByRole("button", { name: "Edit" }).click();
  await page.getByRole("button", { name: `Remove sign-in host ${HOST}` }).click();
  await page.getByRole("button", { name: "Save target" }).click();
  await expect(page.getByText("Authorised", { exact: true }).first()).toBeVisible();
  await expect(panel).toHaveCount(0);
});

test("an admin approves the address and revokes it, and the Manager asks again", async () => {
  await adminPage.goto("/dashboard");
  await adminPage.getByRole("link", { name: /Review in Users/ }).click();
  const pending = adminPage.getByRole("table", { name: "Waiting for approval" });
  const approved = adminPage.getByRole("table", { name: "Approved addresses" });
  await expect(pending.getByText(ADDRESS)).toBeVisible();
  await shots(adminPage, "private-addresses");
  await pending.getByRole("button", { name: `Approve ${ADDRESS}` }).click();
  await shots(adminPage, "private-address-approve");
  await adminPage.getByRole("button", { name: "Approve address" }).click();
  await expect(approved.getByText(ADDRESS)).toBeVisible();
  await expect(adminPage.getByText("No requests")).toBeVisible();

  await taniaPage.goto("/projects/intranet/targets");
  await expect(taniaPage.getByText("Private address · approved")).toBeVisible();
  await shots(taniaPage, "targets-list");
  await taniaPage.getByRole("button", { name: "More actions for portal" }).click();
  await expectWhole(taniaPage.getByRole("menu"));
  await shots(taniaPage, "targets-list-menu");
  await taniaPage.keyboard.press("Escape");

  await approved.getByRole("button", { name: `Revoke ${ADDRESS}` }).click();
  await adminPage.getByRole("dialog").getByRole("button", { name: "Revoke" }).click();
  await expect(adminPage.getByText("No approved addresses")).toBeVisible();

  await taniaPage.getByRole("link", { name: "portal", exact: true }).click();
  await expect(taniaPage.getByText(/An admin revoked the approval/)).toBeVisible();
  await expect(taniaPage.getByText(ADDRESS)).toHaveCount(0);
  await taniaPage.getByRole("button", { name: "Ask again" }).click();
  await expect(taniaPage.getByText("Private address · waiting for an admin")).toBeVisible();

  await adminPage.goto("/users/audit");
  await expect(
    adminPage.getByText(`Private address revoked in intranet: portal, ${ADDRESS} (${HOST}:8080)`),
  ).toBeVisible();
});

test("only admins open Private addresses, and a Manager deletes a target", async () => {
  await taniaPage.goto("/users/private-addresses");
  await expect(taniaPage).toHaveURL(/\/dashboard$/);
  expect((await taniaPage.request.get("/api/v1/private-addresses")).status()).toBe(403);
  await taniaPage.goto("/projects/intranet/targets");
  await taniaPage.getByRole("button", { name: "More actions for portal" }).click();
  await taniaPage.getByRole("menuitem", { name: "Delete…" }).click();
  await taniaPage.getByRole("button", { name: "Delete target" }).click();
  await expect(taniaPage.getByText("No targets yet")).toBeVisible();
});

// localhost is the computer where whisker runs, not one of its containers.
test("an admin approves this computer when saving, and a Manager waits", async () => {
  const add = async (page: Page, name: string, url: string, ...more: string[]) => {
    await page.goto("/projects/intranet/targets/new");
    await page.getByLabel("Name", { exact: true }).fill(name);
    await page.getByLabel("Start URL", { exact: true }).fill(url);
    for (const host of more) {
      await page.getByRole("button", { name: "Add host" }).click();
      await page.getByLabel("Host", { exact: true }).last().fill(host);
    }
    await page.getByRole("button", { name: "Save target" }).click();
    await expect(page.getByRole("heading", { name, exact: true })).toBeVisible();
  };
  const dialog = adminPage.getByRole("dialog");

  await add(adminPage, "local", "http://localhost:3000/", HOST);
  await expect(dialog.getByText("Approve 2 private addresses?")).toBeVisible();
  await expect(dialog.getByText("This computer", { exact: true })).toBeVisible();
  await expect(dialog.getByText(ADDRESS)).toBeVisible();
  await shots(adminPage, "target-approve-on-save");
  // Cancel leaves them waiting, and the page does not ask again.
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(
    adminPage.getByText("localhost:3000 is the computer where whisker runs."),
  ).toBeVisible();
  await shots(adminPage, "target-page-this-computer");
  await adminPage.reload();
  await expect(adminPage.getByText("Private address · waiting for an admin")).toBeVisible();
  await expect(dialog).toHaveCount(0);
  // Saving it again asks again.
  await adminPage.getByRole("button", { name: "Edit" }).click();
  await adminPage.getByRole("button", { name: "Save target" }).click();
  await dialog.getByRole("button", { name: "Approve addresses" }).click();
  await expect(adminPage.getByText("Private address · approved")).toBeVisible();
  await expect(dialog).toHaveCount(0);

  await add(taniaPage, "dev", "http://127.0.0.1:4000/");
  await expect(taniaPage.getByText("Private address · waiting for an admin")).toBeVisible();
  await expect(taniaPage.getByRole("dialog")).toHaveCount(0);

  await adminPage.goto("/users/private-addresses");
  await expect(
    adminPage.getByRole("button", { name: "Approve this computer (127.0.0.1:4000)" }),
  ).toBeVisible();
  await shots(adminPage, "private-addresses-this-computer");
  await adminPage.goto("/users/audit");
  await expect(
    adminPage.getByText(
      "Private address approved in intranet: local, this computer (localhost:3000)",
    ),
  ).toBeVisible();
});
