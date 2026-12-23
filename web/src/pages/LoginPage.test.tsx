import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { setSession } from "../api/client.ts";
import { adminUser, fakeApi } from "../test/fakeApi.ts";
import { renderApp } from "../test/render.tsx";

afterEach(() => {
  setSession(null);
  vi.unstubAllGlobals();
  window.sessionStorage.clear();
});

const anonymous = {
  "GET /api/v1/auth/me": () => ({ status: 401, body: { error: "unauthorized" } }),
};

describe("LoginPage", () => {
  it("shows one generic error, clears and focuses the password", async () => {
    fakeApi({
      ...anonymous,
      "POST /api/v1/auth/login": () => ({ status: 401, body: { error: "invalid_credentials" } }),
    });
    renderApp("/login");
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Username"), "jose");
    await user.type(screen.getByLabelText("Password"), "wrong password");
    await user.click(screen.getByRole("button", { name: "Sign in" }));

    expect(await screen.findByRole("alert")).toHaveProperty(
      "textContent",
      "Invalid username, password or code.",
    );
    const password = screen.getByLabelText<HTMLInputElement>("Password");
    expect(password.value).toBe("");
    expect(document.activeElement).toBe(password);
  });

  it("asks for the code after a correct password, then signs in", async () => {
    const api = fakeApi({
      ...anonymous,
      "POST /api/v1/auth/login": (_req, body) =>
        (body as { code?: string }).code
          ? { status: 200, body: { user: adminUser } }
          : { status: 401, body: { error: "mfa_required" } },
    });
    const { router } = renderApp("/login");
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Username"), "jose");
    await user.type(screen.getByLabelText("Password"), "the right password");
    await user.click(screen.getByRole("button", { name: "Sign in" }));

    const code = await screen.findByLabelText("Authentication code");
    expect(screen.getByLabelText<HTMLInputElement>("Username").readOnly).toBe(true);
    expect(screen.getByLabelText<HTMLInputElement>("Password").readOnly).toBe(true);
    await user.type(code, "123456");
    await user.click(screen.getByRole("button", { name: "Verify and sign in" }));

    await waitFor(() => expect(router.state.location.pathname).toBe("/dashboard"));
    const logins = api.calls.filter((c) => c.path === "/api/v1/auth/login");
    expect(logins.at(-1)?.body).toEqual({
      username: "jose",
      password: "the right password",
      code: "123456",
    });
  });

  it("goes back to the credentials step with a different account", async () => {
    fakeApi({
      ...anonymous,
      "POST /api/v1/auth/login": () => ({ status: 401, body: { error: "mfa_required" } }),
    });
    renderApp("/login");
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Username"), "jose");
    await user.type(screen.getByLabelText("Password"), "the right password");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    await user.click(await screen.findByRole("button", { name: "Use a different account" }));
    expect(screen.queryByLabelText("Authentication code")).toBeNull();
    expect(screen.getByLabelText<HTMLInputElement>("Password").value).toBe("");
  });

  it("shows the session-expired notice and keeps the username", async () => {
    window.sessionStorage.setItem("whisker.lastUsername", "jose");
    fakeApi(anonymous);
    renderApp("/login?expired=1");
    expect(await screen.findByRole("status")).toHaveProperty(
      "textContent",
      "Your session expired. Sign in again.",
    );
    expect(screen.getByLabelText<HTMLInputElement>("Username").value).toBe("jose");
  });
});

describe("LoginPage empty fields", () => {
  it("moves to the empty field instead of ignoring the click", async () => {
    fakeApi(anonymous);
    renderApp("/login");
    const user = userEvent.setup();
    await screen.findByLabelText("Username");
    await user.type(screen.getByLabelText("Username"), "jose");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(document.activeElement).toBe(screen.getByLabelText("Password"));
  });
});
