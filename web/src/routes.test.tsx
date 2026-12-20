import { waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { setSession } from "./api/client.ts";
import { adminUser, fakeApi } from "./test/fakeApi.ts";
import { renderApp } from "./test/render.tsx";

afterEach(() => {
  setSession(null);
  vi.unstubAllGlobals();
});

function meReturns(user: typeof adminUser | null) {
  fakeApi({
    "GET /api/v1/auth/me": () =>
      user ? { status: 200, body: user } : { status: 401, body: { error: "unauthorized" } },
    "POST /api/v1/auth/mfa/setup": () => ({
      status: 200,
      body: { secret: "JBSWY3DPEHPK3PXP", otpauth_uri: "otpauth://totp/x" },
    }),
  });
}

describe("route guards", () => {
  const cases: [string, typeof adminUser | null, string][] = [
    ["/account", null, "/login"],
    ["/setup/mfa", null, "/login"],
    ["/account", { ...adminUser, restrictions: ["mfa_enrollment"] }, "/setup/mfa"],
    [
      "/account",
      { ...adminUser, restrictions: ["password_change", "mfa_enrollment"] },
      "/setup/password",
    ],
    ["/setup/password", { ...adminUser, restrictions: ["mfa_enrollment"] }, "/setup/mfa"],
    ["/setup/mfa", adminUser, "/account"],
    ["/login", adminUser, "/account"],
    ["/nowhere", adminUser, "/account"],
  ];
  for (const [from, user, to] of cases) {
    it(`${from} with ${user ? JSON.stringify(user.restrictions) : "no session"} goes to ${to}`, async () => {
      meReturns(user);
      const { router } = renderApp(from);
      await waitFor(() => expect(router.state.location.pathname).toBe(to));
    });
  }
});
