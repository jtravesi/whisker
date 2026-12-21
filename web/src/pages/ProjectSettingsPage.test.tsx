import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { setSession } from "../api/client.ts";
import type { Project } from "../features/projects/format.ts";
import { fakeApi } from "../test/fakeApi.ts";
import { project, PROJECT_ID, regularUser, stubDialogs } from "../test/projects.ts";
import { renderApp } from "../test/render.tsx";

stubDialogs();

afterEach(() => {
  setSession(null);
  vi.unstubAllGlobals();
});

const base = `/api/v1/projects/${PROJECT_ID}`;

function setup(p: Project, extra: Parameters<typeof fakeApi>[0] = {}) {
  let current = p;
  const api = fakeApi({
    "GET /api/v1/auth/me": () => ({ status: 200, body: regularUser }),
    "GET /api/v1/projects": (req) => {
      const name = new URL(req.url).searchParams.get("name");
      return { status: 200, body: { projects: !name || name === current.name ? [current] : [] } };
    },
    [`PATCH ${base}`]: (_req, body) => {
      current = { ...current, ...(body as Partial<Project>) };
      return { status: 200, body: current };
    },
    ...extra,
  });
  const app = renderApp(`/projects/${p.name}/settings`);
  return { api, ...app, user: userEvent.setup() };
}

describe("ProjectSettingsPage", () => {
  it("saves only the changed settings", async () => {
    const { api, user } = setup(project());
    const form = await screen.findByRole("form", { name: "Project settings" });
    expect((within(form).getByLabelText("Name") as HTMLInputElement).value).toBe("acme-webshop");
    await user.clear(within(form).getByLabelText(/Description/));
    await user.type(within(form).getByLabelText(/Description/), "Shop and back office ");
    await user.selectOptions(within(form).getByLabelText("CVSS version shown"), "3.1");
    await user.click(within(form).getByRole("button", { name: "Save changes" }));

    expect(await within(form).findByText("Settings saved.")).toBeTruthy();
    expect(api.calls.find((c) => c.method === "PATCH")?.body).toEqual({
      description: "Shop and back office",
      cvss_version: "3.1",
    });
  });

  it("keeps the form open and focuses an invalid name", async () => {
    const { api, user } = setup(project());
    const form = await screen.findByRole("form", { name: "Project settings" });
    const name = within(form).getByLabelText("Name");
    await user.clear(name);
    await user.type(name, "acme webshop");
    await user.click(within(form).getByRole("button", { name: "Save changes" }));

    expect(within(form).getByText("Fix the highlighted field to save.")).toBeTruthy();
    expect(within(form).getByText("Use 3–64 lowercase letters, digits or hyphens.")).toBeTruthy();
    expect(document.activeElement).toBe(name);
    expect(api.calls.some((c) => c.method === "PATCH")).toBe(false);
  });

  it("follows a rename to the new URL", async () => {
    const { router, user } = setup(project());
    const form = await screen.findByRole("form", { name: "Project settings" });
    const name = within(form).getByLabelText("Name");
    await user.clear(name);
    await user.type(name, "acme-store");
    await user.click(within(form).getByRole("button", { name: "Save changes" }));

    await waitFor(() =>
      expect(router.state.location.pathname).toBe("/projects/acme-store/settings"),
    );
    expect(await screen.findByText("Settings saved.")).toBeTruthy();
    expect(screen.getByRole("heading", { level: 1, name: "acme-store" })).toBeTruthy();
  });

  it("archives from the danger zone", async () => {
    const { api, user } = setup(project(), {
      [`POST ${base}/archive`]: () => ({
        status: 200,
        body: project({ archived_at: "2026-12-21T10:00:00Z" }),
      }),
    });
    expect(
      await screen.findByText("A project can be deleted only after it is archived."),
    ).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Archive project" }));
    const dialog = screen.getByRole("dialog", { name: "Archive acme-webshop?" });
    expect(within(dialog).getByText("No member changes")).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: "Archive project" }));
    await waitFor(() => expect(api.calls.some((c) => c.path === `${base}/archive`)).toBe(true));
  });

  it("offers Restore and Delete on an archived project, delete needs the typed name", async () => {
    const { api, router, user } = setup(project({ archived_at: "2026-12-10T10:00:00Z" }), {
      [`DELETE ${base}`]: () => ({ status: 204 }),
    });
    expect(await screen.findByRole("button", { name: "Restore project" })).toBeTruthy();
    // Archived projects are read-only, for Managers too.
    expect(screen.queryByRole("form", { name: "Project settings" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Archive project" })).toBeNull();

    await user.click(screen.getByRole("button", { name: "Delete project" }));
    const dialog = screen.getByRole("dialog", { name: "Delete acme-webshop?" });
    const confirm = within(dialog).getByRole("button", {
      name: "Delete project",
    }) as HTMLButtonElement;
    expect(confirm.disabled).toBe(true);
    const input = within(dialog).getByLabelText(/to confirm/);
    await user.type(input, "acme-websho");
    expect(confirm.disabled).toBe(true);
    await user.type(input, "p");
    expect(within(dialog).getByText("Name matches")).toBeTruthy();
    expect(confirm.disabled).toBe(false);
    await user.click(confirm);

    await waitFor(() => expect(router.state.location.pathname).toBe("/projects"));
    const del = api.calls.find((c) => c.method === "DELETE");
    expect(del?.path).toBe(base);
  });

  it("is read-only for Analysts and Viewers", async () => {
    setup(project({ my_role: "viewer", report_language: "es" }));
    expect(
      await screen.findByText("Only Managers and admins can change these settings."),
    ).toBeTruthy();
    expect(screen.getByText("Español")).toBeTruthy();
    expect(screen.getByText("02 Dec 2026", { exact: false })).toBeTruthy();
    expect(screen.getByText("jdoe")).toBeTruthy();
    expect(screen.queryByRole("form", { name: "Project settings" })).toBeNull();
    expect(screen.queryByText("Danger zone")).toBeNull();
  });
});
