import { screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { version } from "../package.json";
import { setSession } from "./api/client.ts";
import { sourceOf } from "./layout/source.ts";
import { adminUser, fakeApi } from "./test/fakeApi.ts";
import { project } from "./test/projects.ts";
import { renderApp } from "./test/render.tsx";

afterEach(() => {
  setSession(null);
  vi.unstubAllGlobals();
});

function meReturns(user: typeof adminUser | null) {
  fakeApi({
    "GET /api/v1/auth/me": () =>
      user ? { status: 200, body: user } : { status: 401, body: { error: "unauthorized" } },
    "GET /api/v1/projects": () => ({
      status: 200,
      body: { projects: [project({ name: "acme" })] },
    }),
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
    ["/setup/mfa", adminUser, "/dashboard"],
    ["/login", adminUser, "/dashboard"],
    ["/nowhere", adminUser, "/dashboard"],
    ["/account", adminUser, "/account"],
    ["/users/audit", adminUser, "/users/audit"],
    ["/users", { ...adminUser, global_role: "user" }, "/dashboard"],
    ["/users/audit", { ...adminUser, global_role: "user" }, "/dashboard"],
    ["/users/private-addresses", { ...adminUser, global_role: "user" }, "/dashboard"],
    ["/nowhere", { ...adminUser, global_role: "user" }, "/dashboard"],
    ["/projects", { ...adminUser, global_role: "user" }, "/projects"],
    ["/dashboard", { ...adminUser, global_role: "user" }, "/dashboard"],
    ["/projects/acme/settings", null, "/login"],
    ["/projects/acme", { ...adminUser, restrictions: ["password_change"] }, "/setup/password"],
    ["/projects/acme", { ...adminUser, global_role: "user" }, "/projects/acme/findings"],
    ["/users", { ...adminUser, restrictions: ["mfa_enrollment"] }, "/setup/mfa"],
  ];
  for (const [from, user, to] of cases) {
    it(`${from} with ${user ? JSON.stringify(user.restrictions) : "no session"} goes to ${to}`, async () => {
      meReturns(user);
      const { router } = renderApp(from);
      await waitFor(() => expect(router.state.location.pathname).toBe(to));
    });
  }
});

describe("version", () => {
  it("is next to the name in the app, and not on the sign-in page", async () => {
    meReturns({ ...adminUser, global_role: "user" });
    const { unmount } = renderApp("/account");
    expect((await screen.findByText("whisker")).parentElement?.textContent).toBe(
      `whisker v${version}`,
    );
    unmount();
    meReturns(null);
    renderApp("/login");
    await screen.findByRole("heading", { name: "Sign in to whisker" });
    expect(screen.queryByText(`v${version}`, { exact: false })).toBeNull();
  });
});

describe("source code link", () => {
  const link = () => screen.findByRole("link", { name: /^Source code ?\(opens in a new tab\)$/ });

  it("leads to the code of the version", async () => {
    expect(sourceOf("0.5.0")).toBe("https://github.com/jtravesi/whisker/tree/v0.5.0");
    expect(sourceOf("0.6.0-dev")).toBe("https://github.com/jtravesi/whisker/tree/main");
    meReturns(adminUser);
    renderApp("/account");
    const a = await link();
    expect(a.getAttribute("href")).toBe(sourceOf(version));
    expect(a.getAttribute("target")).toBe("_blank");
    expect(a.getAttribute("rel")).toBe("noopener");
  });

  it("leads to the address of a modified version", async () => {
    meReturns({ ...adminUser, source_url: "https://git.example.com/fork" });
    renderApp("/account");
    expect((await link()).getAttribute("href")).toBe("https://git.example.com/fork");
  });

  it("is not on the sign-in page nor in the setup of an account", async () => {
    meReturns(null);
    const { unmount } = renderApp("/login");
    await screen.findByRole("heading", { name: "Sign in to whisker" });
    expect(screen.queryByText("Source code")).toBeNull();
    unmount();
    meReturns({ ...adminUser, restrictions: ["mfa_enrollment"] });
    renderApp("/account");
    await screen.findByText("Signed in as", { exact: false });
    expect(screen.queryByText("Source code")).toBeNull();
  });
});

describe("logout", () => {
  it("keeps the session when the server does not end it", async () => {
    const userEvent = (await import("@testing-library/user-event")).default;
    let status = 500;
    fakeApi({
      "GET /api/v1/auth/me": () => ({ status: 200, body: adminUser }),
      "POST /api/v1/auth/logout": () => ({ status }),
    });
    const { router } = renderApp("/account");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: /Admin/ }));
    await user.click(screen.getByRole("menuitem", { name: "Log out" }));
    await new Promise((r) => setTimeout(r, 50));
    expect(router.state.location.pathname).toBe("/account");

    status = 204;
    await user.click(screen.getByRole("menuitem", { name: "Log out" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/login"));
  });
});
