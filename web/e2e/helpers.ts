// Shared by the E2E specs. They run in order in one worker against one
// throwaway stack (make e2e), so the bootstrap admin's current password and
// authenticator live here: self-service.spec.ts sets them up and
// users-admin.spec.ts reuses them.
import { expect, test, type Page } from "@playwright/test";

import { stepAt, totp } from "./totp.ts";

/** An authenticator app: each code comes from a time step not used yet. */
export class Authenticator {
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

export const admin = {
  username: "admin",
  password: process.env.E2E_ADMIN_PASSWORD ?? "",
  app: new Authenticator(),
};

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
