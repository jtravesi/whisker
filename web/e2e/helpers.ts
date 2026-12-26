// Shared by the E2E specs. They run in order in one worker against one
// throwaway stack (make e2e), so the bootstrap admin's current password and
// authenticator live here: self-service.spec.ts sets them up and
// users-admin.spec.ts reuses them.
import { gzipSync } from "node:zlib";

import { expect, test, type Browser, type Cookie, type Page, type Locator } from "@playwright/test";

import { firstStep, stepAt, totp } from "./totp.ts";

/**
 * An authenticator app. whisker takes each code once, in order, and also the
 * ones of the time steps before and after the current one. So there are three
 * codes to use at once, and only then does it wait for the next step.
 */
export class Authenticator {
  secret = "";
  private lastStep = 0;

  async code(): Promise<string> {
    const step = Math.max(this.lastStep + 1, firstStep(Date.now()));
    while (step > stepAt(Date.now()) + 1) {
      await new Promise((r) => setTimeout(r, 500));
    }
    this.lastStep = step;
    return totp(this.secret, step);
  }
}

export const admin = {
  username: "admin",
  password: process.env.E2E_ADMIN_PASSWORD ?? "",
  app: new Authenticator(),
  /** The session of the last sign-in, for the tests that are not about it. */
  session: [] as Cookie[],
};

/** Keeps the admin's session of this page for the next tests. */
export async function keepAdminSession(page: Page) {
  admin.session = await page.context().cookies();
}

/** Opens the app as the admin, already signed in. */
export async function openAsAdmin(page: Page) {
  await page.context().addCookies(admin.session);
  await page.goto("/dashboard");
  await expect(page.getByRole("button", { name: /Admin/ })).toBeVisible();
}

/** Fails the test on any CSP violation in the browser console (SEC-16). */
export function watchCsp() {
  let violations: string[] = [];
  test.beforeEach(({ page }) => {
    violations = [];
    page.on("console", (msg) => {
      if (/Content Security Policy/i.test(msg.text())) violations.push(msg.text());
    });
  });
  test.afterEach(() => {
    expect(violations, "CSP violations in the browser console").toEqual([]);
  });
}

export async function shot(page: Page, name: string) {
  await page.screenshot({ path: test.info().outputPath(`${name}.png`), fullPage: true });
}

/** The open row menu is whole: neither the table nor the window cuts it. */
export async function expectWhole(menu: Locator) {
  await expect(menu).toBeInViewport({ ratio: 1 });
  const covered = await menu.evaluate((el) => {
    const { left, right, top, bottom } = el.getBoundingClientRect();
    return [
      { x: left + 8, y: top + 8 },
      { x: right - 8, y: top + 8 },
      { x: left + 8, y: bottom - 8 },
      { x: right - 8, y: bottom - 8 },
    ].filter(({ x, y }) => !el.contains(document.elementFromPoint(x, y))).length;
  });
  expect(covered, "corners of the menu that are not visible").toBe(0);
}

/** Signs in through the login page; with app, answers the code step. */
export async function signIn(page: Page, username: string, password: string, app?: Authenticator) {
  await page.goto("/login");
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  if (app) {
    await page.getByLabel("Authentication code").fill(await app.code());
    await page.getByRole("button", { name: "Verify and sign in" }).click();
  }
}

export function secretFrom(text: string | null): string {
  return (text ?? "").replace(/\s/g, "");
}

let people = 0;

/**
 * A page in its own browser context: one per person, each with their own
 * address, because whisker limits the sign-ins of each one.
 */
export async function newPage(browser: Browser): Promise<Page> {
  people += 1;
  const context = await browser.newContext({
    baseURL: "http://localhost:8080",
    extraHTTPHeaders: { "X-Forwarded-For": `192.0.2.${String(people)}` },
  });
  return context.newPage();
}

/** The scan that users-black-box.spec.ts starts and users-shop.spec.ts checks. */
export const blackBox = { project: "", scan: "" };
/** The same as a test user: users-login-test.spec.ts starts it. */
export const grayBox = { scan: "" };

/** A screenshot of the window in each theme. */
export async function shots(page: Page, name: string) {
  for (const theme of ["light", "dark"]) {
    await page.evaluate((t) => (document.documentElement.dataset.theme = t), theme);
    await shot(page, `${name}-${theme}`);
  }
}

/** Calls the API as the person of a page, and checks the status of the answer. */
export async function sender(page: Page) {
  const me = (await (await page.request.get("/api/v1/auth/me")).json()) as { csrf_token: string };
  return async <T>(method: string, path: string, status: number, data?: object): Promise<T> => {
    const res = await page.request.fetch(path, {
      method,
      headers: { "X-CSRF-Token": me.csrf_token },
      ...(data && { data }),
    });
    expect(res.status(), `${method} ${path}: ${await res.text()}`).toBe(status);
    return (status === 204 ? undefined : await res.json()) as T;
  };
}

/** An admin creates a user through the API; returns the temporary password. */
export async function createUser(
  adminPage: Page,
  username: string,
  displayName: string,
): Promise<string> {
  const me = (await (await adminPage.request.get("/api/v1/auth/me")).json()) as {
    csrf_token: string;
  };
  const res = await adminPage.request.post("/api/v1/users", {
    headers: { "X-CSRF-Token": me.csrf_token },
    data: { username, display_name: displayName, global_role: "user" },
  });
  expect(res.status(), await res.text()).toBe(201);
  return ((await res.json()) as { temporary_password: string }).temporary_password;
}

/** First sign-in: the temporary password is replaced, then the app opens. */
export async function firstSignIn(page: Page, username: string, temporary: string) {
  await signIn(page, username, temporary);
  await expect(page).toHaveURL(/\/setup\/password$/);
  const password = `${username} has a long password`;
  await page.getByLabel("Temporary password").fill(temporary);
  await page.getByLabel("New password", { exact: true }).fill(password);
  await page.getByLabel("Confirm new password").fill(password);
  await page.getByRole("button", { name: "Change password and continue" }).click();
  await expect(page).toHaveURL(/\/dashboard$/);
}

/**
 * A minimal ustar archive, gzipped: regular files only. Built here so no
 * binary fixture is committed.
 */
export function tarGz(files: Record<string, string>): Buffer {
  const blocks: Buffer[] = [];
  for (const [name, text] of Object.entries(files)) {
    const data = Buffer.from(text, "utf8");
    const h = Buffer.alloc(512);
    const field = (value: string, offset: number, length: number) =>
      h.write(value, offset, length, "ascii");
    const octal = (n: number, length: number) => n.toString(8).padStart(length - 1, "0") + "\0";
    field(name, 0, 100);
    field(octal(0o644, 8), 100, 8);
    field(octal(0, 8), 108, 8);
    field(octal(0, 8), 116, 8);
    field(octal(data.length, 12), 124, 12);
    field(octal(Math.floor(Date.now() / 1000), 12), 136, 12);
    field("        ", 148, 8); // checksum placeholder: spaces
    field("0", 156, 1); // regular file
    field("ustar\0", 257, 6);
    field("00", 263, 2);
    let sum = 0;
    for (const b of h) sum += b;
    field(sum.toString(8).padStart(6, "0") + "\0 ", 148, 8);
    blocks.push(h, data, Buffer.alloc((512 - (data.length % 512)) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return gzipSync(Buffer.concat(blocks));
}
