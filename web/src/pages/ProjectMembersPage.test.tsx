import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { setSession } from "../api/client.ts";
import type { Member, Project } from "../features/projects/format.ts";
import { adminUser, fakeApi } from "../test/fakeApi.ts";
import { member, project, PROJECT_ID, regularUser, stubDialogs } from "../test/projects.ts";
import { renderApp } from "../test/render.tsx";

stubDialogs();

afterEach(() => {
  setSession(null);
  vi.unstubAllGlobals();
});

const jane = member("jdoe", "Jane Doe", "manager");
const alex = member("arivera", "Alex Rivera", "analyst");
const chris = member("cpark", "Chris Park", "analyst", {
  status: "disabled",
  added_at: "2026-11-11T10:00:00Z",
});
const members = [jane, alex, chris];

const candidates = [
  "lsanz:Laura Sanz",
  "lnavarro:Leo Navarro",
  "alopez:Alba López",
  "lortiz:Lola Ortiz",
]
  .map((s) => s.split(":") as [string, string])
  .map(([username, name], i) => ({
    id: `6f1c2b1e-0000-4000-8000-${String(900 + i).padStart(12, "0")}`,
    username,
    display_name: name,
  }));

const base = `/api/v1/projects/${PROJECT_ID}`;

function setup(
  p: Project,
  extra: Parameters<typeof fakeApi>[0] = {},
  list: Member[] = members,
  me: typeof adminUser = regularUser,
) {
  const api = fakeApi({
    "GET /api/v1/auth/me": () => ({ status: 200, body: me }),
    "GET /api/v1/projects": (req) => {
      const name = new URL(req.url).searchParams.get("name");
      return { status: 200, body: { projects: name === p.name ? [p] : [] } };
    },
    [`GET ${base}/members`]: () => ({ status: 200, body: { members: list } }),
    ...extra,
  });
  const app = renderApp(`/projects/${p.name}`);
  return { api, ...app, user: userEvent.setup() };
}

const rowOf = async (name: string) =>
  within((await screen.findByText(name)).closest("tr") as HTMLElement);

describe("ProjectMembersPage", () => {
  it("opens on Members with the project header and the members table", async () => {
    const { router } = setup(project());
    await waitFor(() =>
      expect(router.state.location.pathname).toBe("/projects/acme-webshop/members"),
    );
    expect(await screen.findByRole("heading", { level: 1, name: "acme-webshop" })).toBeTruthy();
    const tabs = screen.getByRole("navigation", { name: "Project sections" });
    await waitFor(() =>
      expect(within(tabs).getByRole("link", { name: "Members" }).getAttribute("aria-current")).toBe(
        "page",
      ),
    );
    // Findings and Scans arrive with later features: no placeholder tabs.
    expect(
      within(tabs)
        .getAllByRole("link")
        .map((l) => l.textContent),
    ).toEqual(["Members", "Settings"]);
    const c = await rowOf("Chris Park");
    expect(c.getByText("Disabled")).toBeTruthy();
    expect(c.getByText("cpark")).toBeTruthy();
    expect(c.getByText("11 Nov 2026")).toBeTruthy();
    expect((await rowOf("Jane Doe")).getByText("Manager")).toBeTruthy();
    expect(screen.getByText("3 members")).toBeTruthy();
  });

  it("disables Change role and Remove for the only Manager, with the reason", async () => {
    const { user } = setup(project());
    await user.click(await screen.findByRole("button", { name: "Actions for Jane Doe" }));
    const menu = screen.getByRole("menu");
    expect(within(menu).getAllByText("A project needs at least one Manager.")).toHaveLength(2);
    expect(within(menu).queryByRole("button")).toBeNull();

    await user.keyboard("{Escape}");
    await user.click(screen.getByRole("button", { name: "Actions for Alex Rivera" }));
    const other = screen.getByRole("menu");
    expect(within(other).getByRole("menuitem", { name: "Change role" })).toBeTruthy();
    expect(within(other).getByRole("menuitem", { name: "Remove from project" })).toBeTruthy();
  });

  it("changes a role and removes a member through the dialogs", async () => {
    const { api, user } = setup(project(), {
      [`PATCH ${base}/members/${alex.user.id}`]: () => ({
        status: 200,
        body: { ...alex, role: "viewer" },
      }),
      [`DELETE ${base}/members/${alex.user.id}`]: () => ({ status: 204 }),
    });
    await user.click(await screen.findByRole("button", { name: "Actions for Alex Rivera" }));
    await user.click(screen.getByRole("menuitem", { name: "Change role" }));
    const dialog = screen.getByRole("dialog", { name: "Change role for Alex Rivera" });
    await user.selectOptions(within(dialog).getByLabelText("Role in acme-webshop"), "viewer");
    expect(within(dialog).getByText(/Viewers can see findings/)).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: "Change role" }));
    await waitFor(() => expect(api.calls.some((c) => c.method === "PATCH")).toBe(true));
    expect(api.calls.find((c) => c.method === "PATCH")?.body).toEqual({ role: "viewer" });

    await user.click(screen.getByRole("button", { name: "Actions for Alex Rivera" }));
    await user.click(screen.getByRole("menuitem", { name: "Remove from project" }));
    const remove = screen.getByRole("dialog", { name: "Remove Alex Rivera from acme-webshop?" });
    expect(within(remove).getByText(/loses access to this project immediately/)).toBeTruthy();
    await user.click(within(remove).getByRole("button", { name: "Remove" }));
    await waitFor(() => expect(api.calls.some((c) => c.method === "DELETE")).toBe(true));
  });

  it("shows the last-Manager error the API returns", async () => {
    const two = [jane, member("mk", "Mia Kovač", "manager")];
    const { user } = setup(
      project(),
      {
        [`PATCH ${base}/members/${jane.user.id}`]: () => ({
          status: 409,
          body: { error: "last_manager" },
        }),
      },
      two,
    );
    await user.click(await screen.findByRole("button", { name: "Actions for Jane Doe" }));
    await user.click(screen.getByRole("menuitem", { name: "Change role" }));
    const dialog = screen.getByRole("dialog");
    await user.selectOptions(within(dialog).getByLabelText(/Role in/), "analyst");
    await user.click(within(dialog).getByRole("button", { name: "Change role" }));
    expect(await within(dialog).findByText("A project needs at least one Manager.")).toBeTruthy();
  });

  for (const role of ["viewer", "analyst"] as const) {
    it(`is read-only for a ${role}`, async () => {
      setup(project({ my_role: role }));
      await screen.findByText("Jane Doe");
      expect(screen.queryByRole("form", { name: "Add member" })).toBeNull();
      expect(screen.queryByRole("button", { name: /Actions for/ })).toBeNull();
    });
  }

  it("lets an admin manage a project where they are only a Viewer", async () => {
    // An admin who is a member gets their member role in my_role, but keeps
    // every permission (F-001).
    setup(project({ my_role: "viewer" }), {}, members, adminUser);
    expect(await screen.findByRole("form", { name: "Add member" })).toBeTruthy();
    expect(await screen.findByRole("button", { name: "Actions for Alex Rivera" })).toBeTruthy();
  });

  it("is read-only on an archived project, with Restore for Managers", async () => {
    setup(project({ archived_at: "2026-12-10T10:00:00Z" }));
    await screen.findByText("Jane Doe");
    const notice = screen.getByText("This project is archived and read-only.").closest("div");
    expect(within(notice as HTMLElement).getByRole("button", { name: "Restore" })).toBeTruthy();
    expect(screen.queryByRole("form", { name: "Add member" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Actions for/ })).toBeNull();
  });

  it("shows the archived notice without Restore to a Viewer", async () => {
    setup(project({ my_role: "viewer", archived_at: "2026-12-10T10:00:00Z" }));
    expect(await screen.findByText("This project is archived and read-only.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Restore" })).toBeNull();
  });

  it("says when a project does not exist or is not visible", async () => {
    fakeApi({
      "GET /api/v1/auth/me": () => ({ status: 200, body: regularUser }),
      "GET /api/v1/projects": () => ({ status: 200, body: { projects: [] } }),
    });
    renderApp("/projects/someone-elses/members");
    expect(
      await screen.findByText("This project does not exist, or you do not have access to it."),
    ).toBeTruthy();
  });
});

describe("Add member", () => {
  it("searches from 2 characters and adds the picked user with a role", async () => {
    const { api, user } = setup(project(), {
      [`GET ${base}/member-candidates`]: () => ({
        status: 200,
        body: { users: candidates, total: 4 },
      }),
      [`POST ${base}/members`]: () => ({
        status: 201,
        body: member("lsanz", "Laura Sanz", "analyst"),
      }),
    });
    const form = await screen.findByRole("form", { name: "Add member" });
    const add = within(form).getByRole("button", { name: "Add" }) as HTMLButtonElement;
    const search = within(form).getByRole("combobox", { name: "User" });
    expect(add.disabled).toBe(true);

    await user.type(search, "l");
    expect(within(form).getByText("Type at least 2 characters.")).toBeTruthy();
    expect(api.calls.some((c) => c.path.endsWith("/member-candidates"))).toBe(false);

    await user.type(search, "a");
    const list = await screen.findByRole("listbox");
    expect(within(list).getByText("4 of 4 matches · up to 10 shown")).toBeTruthy();
    const call = api.calls.find((c) => c.path.endsWith("/member-candidates"));
    expect(call).toBeTruthy();
    expect(add.disabled).toBe(true);

    await user.click(within(list).getByText("Laura Sanz"));
    expect((search as HTMLInputElement).value).toBe("Laura Sanz · lsanz");
    expect(add.disabled).toBe(false);
    await user.click(add);
    await waitFor(() =>
      expect(api.calls.find((c) => c.method === "POST")?.body).toEqual({
        user_id: candidates[0]?.id,
        role: "analyst",
      }),
    );
    await waitFor(() => expect((search as HTMLInputElement).value).toBe(""));
  });

  it("says when nobody matches, and narrows long result lists", async () => {
    let total = 0;
    const { user } = setup(project(), {
      [`GET ${base}/member-candidates`]: () => ({
        status: 200,
        body: { users: total ? candidates : [], total },
      }),
    });
    const search = await screen.findByRole("combobox", { name: "User" });
    await user.type(search, "zz");
    expect(
      await screen.findByText(
        "No matching users. Disabled accounts and current members are not listed.",
      ),
    ).toBeTruthy();

    total = 23;
    await user.type(search, "z");
    expect(
      await screen.findByText("Showing 10 of 23. Type more to narrow the search."),
    ).toBeTruthy();
  });
});
