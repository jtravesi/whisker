import { expect, test, type Page } from "@playwright/test";

import {
  admin,
  Authenticator,
  keepAdminSession,
  openAsAdmin,
  secretFrom,
  shot,
  signIn,
  watchCsp,
} from "./helpers.ts";

// One bootstrap admin goes through the whole self-service flow, in order.
// Tests that are not about signing in reuse the last session: each sign-in
// needs a new code, and there is one every 30 seconds.
test.describe.configure({ mode: "serial", timeout: 90_000 });

watchCsp();

const USERNAME = admin.username;
const adminApp = admin.app;
const lucasPassword = "lucas picked a long one";
const freshCode = () => adminApp.code();
const signInAdmin = (page: Page, withCode: boolean) =>
  signIn(page, USERNAME, admin.password, withCode ? adminApp : undefined);

test("a wrong password shows one generic error", async ({ page }) => {
  expect(admin.password, "E2E_ADMIN_PASSWORD must be set").not.toBe("");
  await page.goto("/");
  await expect(page).toHaveURL(/\/login$/);
  await shot(page, "login");
  await page.getByLabel("Username").fill(USERNAME);
  await page.getByLabel("Password").fill("not the password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toHaveText("Invalid username, password or code.");
  await expect(page.getByLabel("Password")).toHaveValue("");
  await shot(page, "login-failed");
});

test("the bootstrap admin must set up MFA, then reaches Account", async ({ page }) => {
  await signInAdmin(page, false);
  await expect(page).toHaveURL(/\/setup\/mfa$/);
  await expect(
    page.getByRole("heading", { name: "Set up two-factor authentication" }),
  ).toBeVisible();
  // Nothing else is reachable while MFA is pending.
  await page.goto("/account");
  await expect(page).toHaveURL(/\/setup\/mfa$/);

  const key = page.getByLabel("Setup key");
  await expect(key).toBeVisible();
  adminApp.secret = secretFrom(await key.textContent());
  await shot(page, "mfa-setup");

  await page.getByLabel("Code from your app").fill("000000");
  await page.getByRole("button", { name: "Confirm and turn on" }).click();
  await expect(page.getByRole("alert")).toContainText("That code is not valid.");

  await page.getByLabel("Code from your app").fill(await freshCode());
  await page.getByRole("button", { name: "Confirm and turn on" }).click();
  await expect(page).toHaveURL(/\/dashboard$/);
  await page.goto("/account");
  await expect(page.getByRole("heading", { name: "Account", level: 1 })).toBeVisible();
  await shot(page, "account");
  await keepAdminSession(page);
});

test("signing out and in again asks for a code", async ({ page }) => {
  await openAsAdmin(page);
  await expect(page.getByRole("complementary")).toContainText(/whisker v\d+\.\d+\.\d+/);
  // The address set in docker-compose.e2e.yml (F-016). It is not opened.
  await expect(
    page.getByRole("link", { name: "Source code (opens in a new tab)" }),
  ).toHaveAttribute("href", "https://git.example.com/whisker-fork");
  await page.getByRole("button", { name: /Admin/ }).click();
  await shot(page, "user-menu");
  await page.getByRole("menuitem", { name: "Log out" }).click();
  await expect(page).toHaveURL(/\/login$/);

  await page.getByLabel("Username").fill(USERNAME);
  await page.getByLabel("Password").fill(admin.password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByLabel("Authentication code")).toBeVisible();
  await expect(page.getByLabel("Password")).toHaveAttribute("readonly", "");
  await shot(page, "login-mfa-step");
  await page.getByLabel("Authentication code").fill(await freshCode());
  await page.getByRole("button", { name: "Verify and sign in" }).click();
  await expect(page).toHaveURL(/\/dashboard$/);
  await keepAdminSession(page);
});

test("the password can be changed from Account", async ({ page }) => {
  await openAsAdmin(page);
  await page.goto("/account");
  await expect(page.getByRole("heading", { name: "Account", level: 1 })).toBeVisible();
  const next = `${admin.password}-changed`;
  await page.getByLabel("Current password").fill("not the password");
  await page.getByLabel("New password", { exact: true }).fill(next);
  await page.getByLabel("Confirm new password").fill(next);
  await page.getByRole("button", { name: "Change password" }).click();
  await expect(page.getByRole("alert")).toHaveText("The current password is not correct.");

  await page.getByLabel("Current password").fill(admin.password);
  await page.getByRole("button", { name: "Change password" }).click();
  await expect(page.getByRole("status")).toHaveText("Password changed.");
  await expect(page.getByLabel("Current password")).toHaveValue("");
  await shot(page, "account-password-changed");
  admin.password = next;

  // The new password works.
  await page.context().clearCookies();
  await signInAdmin(page, true);
  await expect(page).toHaveURL(/\/dashboard$/);
  await keepAdminSession(page);
});

test("the theme choice survives a reload", async ({ page }) => {
  await openAsAdmin(page);
  await page.getByRole("button", { name: /Admin/ }).click();
  await page.getByRole("button", { name: "Light" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await shot(page, "account-light");
  await page.goto("/login");
});

test("a user with a temporary password changes it, then turns MFA on and off", async ({ page }) => {
  // The admin creates the account through the API (the Users screen comes next).
  await openAsAdmin(page);
  const me = (await (await page.request.get("/api/v1/auth/me")).json()) as { csrf_token: string };
  const created = await page.request.post("/api/v1/users", {
    headers: { "X-CSRF-Token": me.csrf_token },
    data: { username: "lucas", display_name: "Lucas Pérez", global_role: "user" },
  });
  expect(created.status(), await created.text()).toBe(201);
  const temp = ((await created.json()) as { temporary_password: string }).temporary_password;
  await page.context().clearCookies();

  await page.goto("/login");
  await page.getByLabel("Username").fill("lucas");
  await page.getByLabel("Password").fill(temp);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).toHaveURL(/\/setup\/password$/);
  await shot(page, "password-forced");
  await page.getByLabel("Temporary password").fill(temp);
  await page.getByLabel("New password", { exact: true }).fill(lucasPassword);
  await page.getByLabel("Confirm new password").fill("lucas picked a long on");
  await expect(page.getByRole("alert")).toHaveText("Passwords do not match.");
  await page.getByLabel("Confirm new password").fill(lucasPassword);
  await page.getByRole("button", { name: "Change password and continue" }).click();
  await expect(page).toHaveURL(/\/dashboard$/);

  // MFA is optional for users: turn it on from Account, in a dialog.
  await page.goto("/account");
  await page.getByRole("button", { name: "Turn on" }).click();
  const dialog = page.getByRole("dialog", { name: "Set up two-factor authentication" });
  await expect(dialog).toBeVisible();
  await shot(page, "mfa-dialog");
  const lucasApp = new Authenticator();
  lucasApp.secret = secretFrom(await dialog.getByLabel("Setup key").textContent());
  await dialog.getByLabel("Code from your app").fill(await lucasApp.code());
  await dialog.getByRole("button", { name: "Confirm and turn on" }).click();
  await expect(dialog).toBeHidden();
  await expect(
    page.getByText("To turn it off, confirm with your password and a current code."),
  ).toBeVisible();
  await shot(page, "account-mfa-on-user");

  await page.getByRole("textbox", { name: "Password", exact: true }).fill(lucasPassword);
  await page.getByLabel("Current code").fill(await lucasApp.code());
  await page.getByRole("button", { name: "Turn off" }).click();
  await expect(page.getByRole("button", { name: "Turn on" })).toBeVisible();
});

test("a session that ends while in use returns to sign-in with a notice", async ({ page }) => {
  // A real sign-in, because the tab remembers who it was. Lucas has no MFA now.
  await signIn(page, "lucas", lucasPassword);
  await expect(page).toHaveURL(/\/dashboard$/);
  await page.goto("/account");
  await expect(page.getByRole("heading", { name: "Account", level: 1 })).toBeVisible();
  // The session disappears server-side (as after a timeout or an admin
  // action): the next API call gets 401.
  await page.context().clearCookies();
  await page.getByLabel("Current password").fill(lucasPassword);
  await page.getByLabel("New password", { exact: true }).fill(`${lucasPassword}-x`);
  await page.getByLabel("Confirm new password").fill(`${lucasPassword}-x`);
  await page.getByRole("button", { name: "Change password" }).click();
  await expect(page).toHaveURL(/\/login\?expired=1$/);
  await expect(page.getByRole("status")).toHaveText("Your session expired. Sign in again.");
  await expect(page.getByLabel("Username")).toHaveValue("lucas");
  await shot(page, "login-expired");
});
