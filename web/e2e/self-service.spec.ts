import { expect, test, type Page } from "@playwright/test";

import { stepAt, totp } from "./totp.ts";

// One bootstrap admin goes through the whole self-service flow, in order.
// Each code must come from a new 30-second step, so tests may wait for one.
test.describe.configure({ mode: "serial", timeout: 90_000 });

const USERNAME = "admin";
let password = process.env.E2E_ADMIN_PASSWORD ?? "";
/** An authenticator: each code comes from a time step not used yet. */
class Authenticator {
  secret = "";
  private lastStep = 0;

  async code(): Promise<string> {
    let step = stepAt(Date.now());
    while (step <= this.lastStep) {
      await new Promise((r) => setTimeout(r, 1000));
      step = stepAt(Date.now());
    }
    this.lastStep = step;
    return totp(this.secret, step);
  }
}

// The strict CSP (SEC-16) must not block anything the app does.
let cspViolations: string[] = [];
test.beforeEach(({ page }) => {
  cspViolations = [];
  page.on("console", (msg) => {
    if (/Content Security Policy/i.test(msg.text())) cspViolations.push(msg.text());
  });
});
test.afterEach(() => {
  expect(cspViolations, "CSP violations in the browser console").toEqual([]);
});

const adminApp = new Authenticator();
const freshCode = () => adminApp.code();

async function shot(page: Page, name: string) {
  await page.screenshot({ path: test.info().outputPath(`${name}.png`), fullPage: true });
}

async function signIn(page: Page, withCode: boolean) {
  await page.goto("/login");
  await page.getByLabel("Username").fill(USERNAME);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  if (withCode) {
    await page.getByLabel("Authentication code").fill(await freshCode());
    await page.getByRole("button", { name: "Verify and sign in" }).click();
  }
}

test("a wrong password shows one generic error", async ({ page }) => {
  expect(password, "E2E_ADMIN_PASSWORD must be set").not.toBe("");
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
  await signIn(page, false);
  await expect(page).toHaveURL(/\/setup\/mfa$/);
  await expect(
    page.getByRole("heading", { name: "Set up two-factor authentication" }),
  ).toBeVisible();
  // Nothing else is reachable while MFA is pending.
  await page.goto("/account");
  await expect(page).toHaveURL(/\/setup\/mfa$/);

  const key = page.getByLabel("Setup key");
  await expect(key).toBeVisible();
  adminApp.secret = ((await key.textContent()) ?? "").replace(/\s/g, "");
  await shot(page, "mfa-setup");

  await page.getByLabel("Code from your app").fill("000000");
  await page.getByRole("button", { name: "Confirm and turn on" }).click();
  await expect(page.getByRole("alert")).toContainText("That code is not valid.");

  await page.getByLabel("Code from your app").fill(await freshCode());
  await page.getByRole("button", { name: "Confirm and turn on" }).click();
  await expect(page).toHaveURL(/\/account$/);
  await expect(page.getByRole("heading", { name: "Account", level: 1 })).toBeVisible();
  await shot(page, "account");
});

test("signing out and in again asks for a code", async ({ page }) => {
  await signIn(page, true);
  await expect(page).toHaveURL(/\/account$/);
  await page.getByRole("button", { name: /Admin/ }).click();
  await shot(page, "user-menu");
  await page.getByRole("menuitem", { name: "Log out" }).click();
  await expect(page).toHaveURL(/\/login$/);

  await page.getByLabel("Username").fill(USERNAME);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByLabel("Authentication code")).toBeVisible();
  await expect(page.getByLabel("Password")).toHaveAttribute("readonly", "");
  await shot(page, "login-mfa-step");
  await page.getByLabel("Authentication code").fill(await freshCode());
  await page.getByRole("button", { name: "Verify and sign in" }).click();
  await expect(page).toHaveURL(/\/account$/);
});

test("the password can be changed from Account", async ({ page }) => {
  await signIn(page, true);
  const next = `${password}-changed`;
  await page.getByLabel("Current password").fill("not the password");
  await page.getByLabel("New password", { exact: true }).fill(next);
  await page.getByLabel("Confirm new password").fill(next);
  await page.getByRole("button", { name: "Change password" }).click();
  await expect(page.getByRole("alert")).toHaveText("The current password is not correct.");

  await page.getByLabel("Current password").fill(password);
  await page.getByRole("button", { name: "Change password" }).click();
  await expect(page.getByLabel("Current password")).toHaveValue("");
  password = next;

  // The new password works.
  await page.context().clearCookies();
  await signIn(page, true);
  await expect(page).toHaveURL(/\/account$/);
});

test("the theme choice survives a reload", async ({ page }) => {
  await signIn(page, true);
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
  await signIn(page, true);
  await expect(page).toHaveURL(/\/account$/);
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
  const lucasPassword = "lucas picked a long one";
  await page.getByLabel("Temporary password").fill(temp);
  await page.getByLabel("New password", { exact: true }).fill(lucasPassword);
  await page.getByLabel("Confirm new password").fill("lucas picked a long on");
  await expect(page.getByRole("alert")).toHaveText("Passwords do not match.");
  await page.getByLabel("Confirm new password").fill(lucasPassword);
  await page.getByRole("button", { name: "Change password and continue" }).click();
  await expect(page).toHaveURL(/\/account$/);

  // MFA is optional for users: turn it on from Account, in a dialog.
  await page.getByRole("button", { name: "Turn on" }).click();
  const dialog = page.getByRole("dialog", { name: "Set up two-factor authentication" });
  await expect(dialog).toBeVisible();
  await shot(page, "mfa-dialog");
  const lucasApp = new Authenticator();
  lucasApp.secret = ((await dialog.getByLabel("Setup key").textContent()) ?? "").replace(/\s/g, "");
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
  await signIn(page, true);
  await expect(page).toHaveURL(/\/account$/);
  // The session disappears server-side (as after a timeout or an admin
  // action): the next API call gets 401.
  await page.context().clearCookies();
  await page.getByLabel("Current password").fill(password);
  await page.getByLabel("New password", { exact: true }).fill(`${password}-x`);
  await page.getByLabel("Confirm new password").fill(`${password}-x`);
  await page.getByRole("button", { name: "Change password" }).click();
  await expect(page).toHaveURL(/\/login\?expired=1$/);
  await expect(page.getByRole("status")).toHaveText("Your session expired. Sign in again.");
  await expect(page.getByLabel("Username")).toHaveValue(USERNAME);
  await shot(page, "login-expired");
});
