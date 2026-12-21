import { expect, test, type Browser, type Page } from "@playwright/test";

import { admin, Authenticator, secretFrom, shot, signIn, watchCsp } from "./helpers.ts";

// Runs after self-service.spec.ts (alphabetical order, one worker, one
// stack): the bootstrap admin already has MFA. The admin manages "marta",
// who uses a second, separate browser context.
test.describe.configure({ mode: "serial", timeout: 120_000 });
watchCsp();

let adminPage: Page;
let martaPage: Page;
let martaPassword = "";
const martaApp = new Authenticator();

async function newPage(browser: Browser): Promise<Page> {
  return (await browser.newContext({ baseURL: "http://localhost:8080" })).newPage();
}

async function rowMenu(name: string) {
  await adminPage.getByRole("button", { name: `Actions for ${name}` }).click();
  return adminPage.getByRole("menu");
}

function row(name: string) {
  return adminPage.getByRole("row").filter({ has: adminPage.getByText(name, { exact: true }) });
}

test.beforeAll(async ({ browser }) => {
  adminPage = await newPage(browser);
  martaPage = await newPage(browser);
});

test("the admin opens Users; own-row actions explain why they are disabled", async () => {
  await signIn(adminPage, admin.username, admin.password, admin.app);
  await expect(adminPage).toHaveURL(/\/projects$/);
  await adminPage.getByRole("link", { name: "Users" }).click();
  await expect(adminPage).toHaveURL(/\/users$/);
  await expect(adminPage.getByRole("heading", { name: "Users", level: 1 })).toBeVisible();
  const menu = await rowMenu(admin.username);
  await expect(menu.getByText("You can't remove your own admin role.")).toBeVisible();
  await expect(menu.getByText("You can't disable your own account.")).toBeVisible();
  await shot(adminPage, "users-own-menu");
  await adminPage.keyboard.press("Escape");
});

test("creating a user shows the temporary password once", async () => {
  await adminPage.getByRole("button", { name: "New user" }).click();
  const dialog = adminPage.getByRole("dialog", { name: "New user" });
  await dialog.getByLabel("Username").fill("marta");
  await dialog.getByLabel("Display name").fill("Marta Díaz");
  await shot(adminPage, "users-new");
  await dialog.getByRole("button", { name: "Create user" }).click();

  const created = adminPage.getByRole("dialog", { name: "User created" });
  await expect(
    created.getByText("marta can now sign in with this temporary password."),
  ).toBeVisible();
  martaPassword = secretFrom(await created.getByLabel("Temporary password").textContent());
  expect(martaPassword).toMatch(/^[A-Za-z0-9]{4}(-[A-Za-z0-9]{4}){3}$/);
  await shot(adminPage, "users-created");
  await created.getByRole("button", { name: "Done" }).click();
  await expect(adminPage.getByText(martaPassword)).toHaveCount(0);
  await expect(row("marta")).toContainText("Active");
});

test("the new user must choose a password at first sign-in", async () => {
  await signIn(martaPage, "marta", martaPassword);
  await expect(martaPage).toHaveURL(/\/setup\/password$/);
  // A password that breaks the rules gets a message, never a dead button.
  await martaPage.getByLabel("Temporary password").fill(martaPassword);
  await martaPage.getByLabel("New password", { exact: true }).fill("short");
  await martaPage.getByRole("button", { name: "Change password and continue" }).click();
  await expect(martaPage.getByRole("alert")).toHaveText("Use 12 to 128 characters.");
  const next = "marta chose a long password";
  await martaPage.getByLabel("Temporary password").fill(martaPassword);
  await martaPage.getByLabel("New password", { exact: true }).fill(next);
  await martaPage.getByLabel("Confirm new password").fill(next);
  await martaPage.getByRole("button", { name: "Change password and continue" }).click();
  await expect(martaPage).toHaveURL(/\/projects$/);
  martaPassword = next;
});

test("resetting the password signs the user out and shows the new one once", async () => {
  const menu = await rowMenu("marta");
  await menu.getByRole("menuitem", { name: "Reset password" }).click();
  const dialog = adminPage.getByRole("dialog", { name: "Password reset for marta" });
  martaPassword = secretFrom(await dialog.getByLabel("New temporary password").textContent());
  await shot(adminPage, "users-password-reset");
  await dialog.getByRole("button", { name: "Done" }).click();

  await martaPage.reload();
  await expect(martaPage).toHaveURL(/\/login/);
});

test("a role change to Admin requires MFA at the next sign-in", async () => {
  const menu = await rowMenu("marta");
  await menu.getByRole("menuitem", { name: "Change role" }).click();
  const dialog = adminPage.getByRole("dialog", { name: "Change role for marta" });
  await expect(
    dialog.getByText("marta will have to set up MFA at next sign-in.", { exact: false }),
  ).toBeVisible();
  await dialog.getByRole("radio", { name: /^Admin/ }).check();
  await shot(adminPage, "users-change-role");
  await dialog.getByRole("button", { name: "Change role" }).click();
  await expect(row("marta")).toContainText("Admin");

  await signIn(martaPage, "marta", martaPassword);
  await expect(martaPage).toHaveURL(/\/setup\/password$/);
  const next = "marta picked another one";
  await martaPage.getByLabel("Temporary password").fill(martaPassword);
  await martaPage.getByLabel("New password", { exact: true }).fill(next);
  await martaPage.getByLabel("Confirm new password").fill(next);
  await martaPage.getByRole("button", { name: "Change password and continue" }).click();
  martaPassword = next;
  await expect(martaPage).toHaveURL(/\/setup\/mfa$/);
  martaApp.secret = secretFrom(await martaPage.getByLabel("Setup key").textContent());
  await martaPage.getByLabel("Code from your app").fill(await martaApp.code());
  await martaPage.getByRole("button", { name: "Confirm and turn on" }).click();
  await expect(martaPage).toHaveURL(/\/projects$/);
});

test("disable signs the user out and blocks sign-in; enable restores it", async () => {
  await (await rowMenu("marta")).getByRole("menuitem", { name: "Disable" }).click();
  const dialog = adminPage.getByRole("dialog", { name: "Disable marta?" });
  await shot(adminPage, "users-disable");
  await dialog.getByRole("button", { name: "Disable" }).click();
  await expect(row("marta")).toContainText("Disabled");

  await martaPage.reload();
  await expect(martaPage).toHaveURL(/\/login/);
  await signIn(martaPage, "marta", martaPassword);
  await expect(martaPage.getByRole("alert")).toHaveText("Invalid username, password or code.");

  await (await rowMenu("marta")).getByRole("menuitem", { name: "Enable" }).click();
  await adminPage
    .getByRole("dialog", { name: "Enable marta?" })
    .getByRole("button", { name: "Enable" })
    .click();
  await expect(row("marta")).toContainText("Active");
});

test("a locked account can be unlocked", async () => {
  // Attempts on a disabled account are not counted: five fresh failures.
  // Each attempt waits for its response: the page clears the password field
  // when a failure comes back.
  for (let i = 0; i < 5; i++) {
    await martaPage.getByLabel("Password").fill("wrong password!!");
    const response = martaPage.waitForResponse((r) => r.url().endsWith("/api/v1/auth/login"));
    await martaPage.getByRole("button", { name: "Sign in" }).click();
    expect((await response).status()).toBe(401);
  }
  await adminPage.reload();
  await expect(row("marta")).toContainText(/Locked until \d\d:\d\d/);
  await shot(adminPage, "users-locked");
  await (await rowMenu("marta")).getByRole("menuitem", { name: "Unlock" }).click();
  await adminPage
    .getByRole("dialog", { name: "Unlock marta?" })
    .getByRole("button", { name: "Unlock" })
    .click();
  await expect(row("marta")).toContainText("Active");

  await signIn(martaPage, "marta", martaPassword, martaApp);
  await expect(martaPage).toHaveURL(/\/projects$/);
});

test("resetting MFA removes the authenticator and signs the user out", async () => {
  await (await rowMenu("marta")).getByRole("menuitem", { name: "Reset MFA" }).click();
  const dialog = adminPage.getByRole("dialog", { name: "Reset MFA for marta?" });
  await dialog.getByRole("button", { name: "Reset MFA" }).click();
  await expect(row("marta")).toContainText("Off");
  await martaPage.reload();
  await expect(martaPage).toHaveURL(/\/login/);
});

test("the audit log lists these events with filters and a total", async () => {
  await adminPage.getByRole("link", { name: "Audit log" }).click();
  await expect(adminPage).toHaveURL(/\/users\/audit$/);
  await expect(adminPage.getByText(/^Showing 1–\d+ of \d+ events$/)).toBeVisible();
  await shot(adminPage, "audit-log");

  await adminPage.getByLabel("Action").selectOption("password_reset");
  const resetRow = adminPage.getByRole("row").filter({ hasText: "Password reset" });
  await expect(resetRow).toHaveCount(1);
  await expect(resetRow).toContainText("admin");
  await expect(resetRow).toContainText("marta");
  await expect(adminPage.getByText("Showing 1–1 of 1 events")).toBeVisible();

  await adminPage.getByLabel("Action").selectOption("role_changed");
  await expect(
    adminPage.getByRole("row").filter({ hasText: "Role changed: User → Admin" }),
  ).toHaveCount(1);
});
