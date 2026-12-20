import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";

import { setSession } from "../api/client.ts";
import { adminUser, fakeApi } from "../test/fakeApi.ts";
import { renderApp } from "../test/render.tsx";

// jsdom lacks the <dialog> modal API.
beforeAll(() => {
  HTMLDialogElement.prototype.showModal = function () {
    this.setAttribute("open", "");
  };
  HTMLDialogElement.prototype.close = function () {
    this.removeAttribute("open");
  };
});

afterEach(() => {
  setSession(null);
  vi.unstubAllGlobals();
});

const now = new Date().toISOString();
const inAnHour = new Date(Date.now() + 3_600_000).toISOString();
const users = [
  {
    id: adminUser.id,
    username: "jose",
    display_name: "Jose",
    global_role: "admin",
    mfa_enabled: true,
    status: "active",
    created_at: now,
    last_login_at: now,
  },
  {
    id: "6f1c2b1e-0000-4000-8000-000000000002",
    username: "ana",
    display_name: "Ana Ruiz",
    global_role: "user",
    mfa_enabled: true,
    status: "locked",
    locked_until: inAnHour,
    created_at: now,
  },
  {
    id: "6f1c2b1e-0000-4000-8000-000000000003",
    username: "pedro",
    display_name: "Pedro Gil",
    global_role: "user",
    mfa_enabled: false,
    status: "disabled",
    created_at: now,
  },
];

function setup(extra: Parameters<typeof fakeApi>[0] = {}) {
  const api = fakeApi({
    "GET /api/v1/auth/me": () => ({ status: 200, body: adminUser }),
    "GET /api/v1/users": () => ({ status: 200, body: { users } }),
    ...extra,
  });
  renderApp("/users");
  return { api, user: userEvent.setup() };
}

async function openMenu(user: ReturnType<typeof userEvent.setup>, username: string) {
  await user.click(await screen.findByRole("button", { name: `Actions for ${username}` }));
  return screen.getByRole("menu");
}

describe("UsersPage", () => {
  it("lists users with status, last login and the You chip", async () => {
    setup();
    const row = async (name: string) =>
      within((await screen.findByText(name)).closest("tr") as HTMLElement);
    expect((await row("jose")).getByText("You")).toBeTruthy();
    expect((await row("jose")).getByText(/^Today \d\d:\d\d$/)).toBeTruthy();
    expect((await row("ana")).getByText(/^Locked until \d\d:\d\d$/)).toBeTruthy();
    expect((await row("pedro")).getByText("Disabled")).toBeTruthy();
    expect((await row("pedro")).getByText("Never")).toBeTruthy();
    expect(screen.getAllByRole("row")).toHaveLength(4);
    expect(screen.getByText("3 users")).toBeTruthy();
  });

  it("filters by search, role, status and MFA", async () => {
    const { user } = setup();
    await screen.findByText("ana");
    await user.type(screen.getByPlaceholderText("Search username or name…"), "gil");
    expect(screen.getAllByRole("row")).toHaveLength(2);
    await user.clear(screen.getByPlaceholderText("Search username or name…"));
    await user.selectOptions(screen.getByLabelText("Status"), "locked");
    expect(screen.getAllByRole("row")).toHaveLength(2);
    await user.selectOptions(screen.getByLabelText("Status"), "all");
    await user.selectOptions(screen.getByLabelText("MFA"), "false");
    expect(screen.getByText("pedro")).toBeTruthy();
    expect(screen.queryByText("ana")).toBeNull();
    await user.selectOptions(screen.getByLabelText("Role"), "admin");
    expect(screen.getByText("No users match these filters.")).toBeTruthy();
  });

  it("disables self-lockout actions on your own row, with the reasons", async () => {
    const { user } = setup();
    const menu = await openMenu(user, "jose");
    expect(within(menu).getByText("You can't remove your own admin role.")).toBeTruthy();
    expect(within(menu).getByText("You can't disable your own account.")).toBeTruthy();
    expect(within(menu).queryByRole("button", { name: "Disable" })).toBeNull();
    // Your own password is changed on the Account page, not reset.
    await user.click(within(menu).getByRole("menuitem", { name: "Reset password" }));
    expect(await screen.findByRole("heading", { name: "Account", level: 1 })).toBeTruthy();
  });

  it("offers Unlock for a locked user and Enable for a disabled one", async () => {
    const { user } = setup();
    let menu = await openMenu(user, "ana");
    expect(within(menu).getByRole("menuitem", { name: "Unlock" })).toBeTruthy();
    expect(within(menu).getByRole("menuitem", { name: "Reset MFA" })).toBeTruthy();
    await user.keyboard("{Escape}");
    menu = await openMenu(user, "pedro");
    expect(within(menu).getByRole("menuitem", { name: "Enable" })).toBeTruthy();
    expect(within(menu).queryByRole("menuitem", { name: "Unlock" })).toBeNull();
    expect(within(menu).queryByRole("menuitem", { name: "Reset MFA" })).toBeNull();
  });

  it("creates a user and shows the temporary password once", async () => {
    const { api, user } = setup({
      "POST /api/v1/users": () => ({
        status: 201,
        body: {
          user: {
            ...users[2],
            id: "6f1c2b1e-0000-4000-8000-000000000009",
            username: "laura",
            status: "active",
          },
          temporary_password: "tq7R-mX4c-Lp9w-Zb2k",
        },
      }),
    });
    await user.click(await screen.findByRole("button", { name: "New user" }));
    const dialog = screen.getByRole("dialog", { name: "New user" });
    await user.type(within(dialog).getByLabelText("Username"), "laura");
    await user.type(within(dialog).getByLabelText("Display name"), "Laura Sanz");
    await user.click(within(dialog).getByRole("button", { name: "Create user" }));

    const created = await screen.findByRole("dialog", { name: "User created" });
    expect(within(created).getByText("tq7R-mX4c-Lp9w-Zb2k")).toBeTruthy();
    expect(within(created).getByText(/it will not be shown again/)).toBeTruthy();
    const post = api.calls.find((c) => c.method === "POST" && c.path === "/api/v1/users");
    expect(post?.body).toEqual({
      username: "laura",
      global_role: "user",
      display_name: "Laura Sanz",
    });
    await user.click(within(created).getByRole("button", { name: "Done" }));
    await waitFor(() => expect(screen.queryByText("tq7R-mX4c-Lp9w-Zb2k")).toBeNull());
  });

  it("shows server errors inside the dialog", async () => {
    const { user } = setup({
      "POST /api/v1/users/6f1c2b1e-0000-4000-8000-000000000002/reset-mfa": () => ({
        status: 409,
        body: { error: "last_mfa_admin" },
      }),
    });
    const menu = await openMenu(user, "ana");
    await user.click(within(menu).getByRole("menuitem", { name: "Reset MFA" }));
    const dialog = screen.getByRole("dialog", { name: "Reset MFA for ana?" });
    await user.click(within(dialog).getByRole("button", { name: "Reset MFA" }));
    expect(await within(dialog).findByRole("alert")).toHaveProperty(
      "textContent",
      "At least one active admin with two-factor authentication must remain.",
    );
  });
});
