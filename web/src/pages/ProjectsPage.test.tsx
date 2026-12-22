import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { setSession } from "../api/client.ts";
import type { Project } from "../features/projects/format.ts";
import { adminUser, fakeApi } from "../test/fakeApi.ts";
import { project, regularUser } from "../test/projects.ts";
import { renderApp } from "../test/render.tsx";

afterEach(() => {
  setSession(null);
  vi.unstubAllGlobals();
});

const active = [
  project({ my_role: "manager", member_count: 4 }),
  project({
    id: "7a1c2b1e-0000-4000-8000-0000000000a2",
    name: "billing-api",
    description: "REST API · FastAPI",
    my_role: "analyst",
  }),
  project({
    id: "7a1c2b1e-0000-4000-8000-0000000000a3",
    name: "legacy-intranet",
    description: "Plain PHP intranet",
    my_role: "admin",
  }),
];
const archived = [
  project({
    id: "7a1c2b1e-0000-4000-8000-0000000000a4",
    name: "old-landing",
    description: "Marketing site, retired",
    archived_at: "2026-11-02T10:00:00Z",
  }),
];

const users = [
  { id: adminUser.id, username: "jose", display_name: "Jose", status: "active" },
  {
    id: "6f1c2b1e-0000-4000-8000-000000000002",
    username: "jdoe",
    display_name: "Jane Doe",
    status: "active",
  },
  {
    id: "6f1c2b1e-0000-4000-8000-000000000003",
    username: "pedro",
    display_name: "Pedro Gil",
    status: "disabled",
  },
].map((u) => ({
  ...u,
  global_role: "user",
  mfa_enabled: false,
  created_at: "2026-12-01T10:00:00Z",
}));

function setup(
  me: typeof adminUser,
  lists: { active: Project[]; archived: Project[] } = { active, archived },
  extra: Parameters<typeof fakeApi>[0] = {},
) {
  const api = fakeApi({
    "GET /api/v1/auth/me": () => ({ status: 200, body: me }),
    "GET /api/v1/projects": (req) => {
      const status = new URL(req.url).searchParams.get("status") ?? "active";
      const projects =
        status === "archived"
          ? lists.archived
          : status === "all"
            ? [...lists.active, ...lists.archived]
            : lists.active;
      return { status: 200, body: { projects } };
    },
    "GET /api/v1/users": () => ({ status: 200, body: { users } }),
    ...extra,
  });
  const app = renderApp("/projects");
  return { api, ...app, user: userEvent.setup() };
}

const row = async (name: string) =>
  within((await screen.findByRole("link", { name })).closest("tr") as HTMLElement);

describe("ProjectsPage", () => {
  it("lists visible projects with the caller's role and no scans yet", async () => {
    setup(adminUser);
    expect(await screen.findByText("Admins see every project")).toBeTruthy();
    const acme = await row("acme-webshop");
    expect(acme.getByText("Manager")).toBeTruthy();
    expect(acme.getByText("4")).toBeTruthy();
    expect(acme.getByText("No scans yet")).toBeTruthy();
    expect(acme.getByText("No findings")).toBeTruthy();
    expect(acme.getByText("Node.js web shop")).toBeTruthy();
    expect((await row("billing-api")).getByText("Analyst")).toBeTruthy();
    const legacy = await row("legacy-intranet");
    expect(legacy.getByText("Admin")).toBeTruthy();
    expect(legacy.getByText("Not a member")).toBeTruthy();
    expect(screen.getByText("3 active projects")).toBeTruthy();
    expect(screen.getByRole("link", { name: "acme-webshop" }).getAttribute("href")).toBe(
      "/projects/acme-webshop",
    );
  });

  it("shows the last scan and the open findings of each project", async () => {
    const scanned = project({
      my_role: "manager",
      last_scan: {
        id: "5c1c2b1e-0000-4000-8000-0000000000c2",
        number: 14,
        mode: "sast",
        status: "running",
        created_at: "2026-12-20T09:00:00Z",
      },
      open_findings: {
        scan_id: "5c1c2b1e-0000-4000-8000-0000000000c1",
        scan_number: 13,
        critical: 3,
        high: 11,
        medium: 0,
        low: 17,
      },
    });
    const running = project({
      id: "7a1c2b1e-0000-4000-8000-0000000000a2",
      name: "billing-api",
      last_scan: {
        id: "5c1c2b1e-0000-4000-8000-0000000000c3",
        number: 1,
        mode: "sast",
        status: "running",
        created_at: "2026-12-19T09:00:00Z",
      },
    });
    setup(regularUser, { active: [scanned, running], archived: [] });
    const acme = await row("acme-webshop");
    expect(acme.getByText("20 Dec 2026")).toBeTruthy();
    expect(acme.getByText("SAST only")).toBeTruthy();
    const counts = ["Critical", "High", "Medium", "Low"].map((level) => acme.getByTitle(level));
    expect(counts.map((c) => c.textContent)).toEqual([
      "CCritical3",
      "HHigh11",
      "MMedium0",
      "LLow17",
    ]);
    const billing = await row("billing-api");
    expect(billing.getByText("19 Dec 2026")).toBeTruthy();
    expect(billing.getByText("No findings")).toBeTruthy();
  });

  it("hides archived projects until the Status filter asks for them", async () => {
    const { api, user } = setup(regularUser);
    await screen.findByRole("link", { name: "acme-webshop" });
    expect(screen.queryByText("old-landing")).toBeNull();
    expect(screen.queryByText("Admins see every project")).toBeNull();

    await user.selectOptions(screen.getByLabelText("Status"), "archived");
    const old = await row("old-landing");
    expect(old.getByText("Archived")).toBeTruthy();
    expect(screen.queryByRole("link", { name: "acme-webshop" })).toBeNull();
    expect(screen.getByText("1 archived project")).toBeTruthy();
    expect(api.calls.some((c) => c.path === "/api/v1/projects")).toBe(true);
  });

  it("searches by name or description", async () => {
    const { user } = setup(regularUser);
    await screen.findByRole("link", { name: "acme-webshop" });
    await user.type(screen.getByLabelText("Search projects"), "fastapi");
    expect(screen.getByRole("link", { name: "billing-api" })).toBeTruthy();
    expect(screen.queryByRole("link", { name: "acme-webshop" })).toBeNull();
    await user.clear(screen.getByLabelText("Search projects"));
    await user.type(screen.getByLabelText("Search projects"), "nothing-like-this");
    expect(screen.getByText("No projects match this search.")).toBeTruthy();
  });

  it("shows the empty states", async () => {
    const { user } = setup(regularUser, { active: [], archived: [] });
    expect(await screen.findByText("No projects yet")).toBeTruthy();
    expect(screen.getByText(/You will be its Manager/)).toBeTruthy();
    await user.selectOptions(screen.getByLabelText("Status"), "archived");
    expect(await screen.findByText("No archived projects.")).toBeTruthy();
  });
});

describe("New project", () => {
  it("lets a user create a project and become its Manager", async () => {
    const created = project({ name: "new-shop" });
    const { api, router, user } = setup(regularUser, undefined, {
      "POST /api/v1/projects": () => ({ status: 201, body: created }),
    });
    await user.click(await screen.findByRole("button", { name: "New project" }));
    const form = screen.getByRole("form", { name: "New project" });
    expect(within(form).getByText("You become the first Manager of this project.")).toBeTruthy();
    expect(within(form).queryByText("First Manager")).toBeNull();

    await user.type(within(form).getByLabelText("Name"), "new-shop");
    await user.type(within(form).getByLabelText(/Description/), "  The new shop  ");
    await user.selectOptions(within(form).getByLabelText("Report language"), "es");
    await user.click(within(form).getByRole("button", { name: "Create project" }));

    await waitFor(() => expect(router.state.location.pathname).toBe("/projects/new-shop/members"));
    const post = api.calls.find((c) => c.method === "POST" && c.path === "/api/v1/projects");
    expect(post?.body).toEqual({
      name: "new-shop",
      description: "The new shop",
      report_language: "es",
      cvss_version: "4.0",
    });
  });

  it("explains an invalid or duplicate name next to the field", async () => {
    const { api, user } = setup(regularUser, undefined, {
      "POST /api/v1/projects": () => ({ status: 409, body: { error: "name_taken" } }),
    });
    await user.click(await screen.findByRole("button", { name: "New project" }));
    const form = screen.getByRole("form", { name: "New project" });
    const name = within(form).getByLabelText("Name");

    await user.type(name, "Acme Webshop");
    await user.click(within(form).getByRole("button", { name: "Create project" }));
    expect(within(form).getByRole("alert").textContent).toContain(
      "Use 3–64 lowercase letters, digits or hyphens.",
    );
    expect(name.getAttribute("aria-invalid")).toBe("true");
    expect(api.calls.some((c) => c.method === "POST")).toBe(false);

    await user.clear(name);
    await user.type(name, "acme-webshop");
    await user.click(within(form).getByRole("button", { name: "Create project" }));
    expect(await within(form).findByText("A project with this name already exists.")).toBeTruthy();
  });

  it("shows the description counter from 450 characters", async () => {
    const { user } = setup(regularUser);
    await user.click(await screen.findByRole("button", { name: "New project" }));
    const description = screen.getByLabelText(/Description/);
    await user.click(description);
    await user.paste("x".repeat(449));
    expect(screen.queryByText("449 / 500")).toBeNull();
    await user.paste("y");
    expect(screen.getByText("450 / 500")).toBeTruthy();
  });

  it("lets an admin choose the First Manager, themselves by default", async () => {
    const { api, user } = setup(adminUser, undefined, {
      "POST /api/v1/projects": () => ({ status: 201, body: project({ name: "mobile-api" }) }),
    });
    await user.click(await screen.findByRole("button", { name: "New project" }));
    const form = screen.getByRole("form", { name: "New project" });
    expect(within(form).queryByText("You become the first Manager of this project.")).toBeNull();
    const picker = within(form).getByRole("combobox", { name: /First Manager/ });
    await waitFor(() => expect((picker as HTMLInputElement).value).toBe("Jose · jose"));

    await user.click(picker);
    const list = await screen.findByRole("listbox");
    expect(within(list).getByText("Jose (you)")).toBeTruthy();
    // Disabled accounts cannot be members.
    expect(within(list).queryByText("Pedro Gil")).toBeNull();

    // Typing over the selected label searches for what was typed, even when
    // the label starts with it.
    fireEvent.change(picker, { target: { value: "j" } });
    expect((picker as HTMLInputElement).value).toBe("j");
    expect(within(screen.getByRole("listbox")).getByText("Jose (you)")).toBeTruthy();
    await user.type(picker, "ane");
    await user.click(within(screen.getByRole("listbox")).getByText("Jane Doe"));
    expect((picker as HTMLInputElement).value).toBe("Jane Doe · jdoe");

    await user.type(within(form).getByLabelText("Name"), "mobile-api");
    await user.click(within(form).getByRole("button", { name: "Create project" }));
    await waitFor(() => expect(api.calls.some((c) => c.method === "POST")).toBe(true));
    const post = api.calls.find((c) => c.method === "POST");
    expect(post?.body).toMatchObject({
      name: "mobile-api",
      first_manager_id: "6f1c2b1e-0000-4000-8000-000000000002",
    });
  });
});
