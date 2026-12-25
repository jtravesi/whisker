import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { setSession } from "../api/client.ts";
import type { Project } from "../features/projects/format.ts";
import { recordedText, type Target } from "../features/targets/format.ts";
import { fakeApi } from "../test/fakeApi.ts";
import { project, PROJECT_ID, regularUser, stubDialogs } from "../test/projects.ts";
import { renderApp } from "../test/render.tsx";
import { targetScan } from "../test/scans.ts";
import { authorisation, host, jane, privateHost, target, TARGET_ID } from "../test/targets.ts";

stubDialogs();

afterEach(() => {
  setSession(null);
  vi.unstubAllGlobals();
});

const base = `/api/v1/projects/${PROJECT_ID}/targets`;
const one = `${base}/${TARGET_ID}`;
const archived = { archived_at: "2026-12-05T10:00:00Z" };

type Routes = Parameters<typeof fakeApi>[0];

function setup(path: string, p: Project, targets: Target[], extra: Routes = {}) {
  const api = fakeApi({
    "GET /api/v1/auth/me": () => ({ status: 200, body: regularUser }),
    "GET /api/v1/projects": () => ({ status: 200, body: { projects: [p] } }),
    [`GET ${base}`]: () => ({ status: 200, body: { targets } }),
    [`GET ${one}`]: () => ({ status: 200, body: targets[0] }),
    [`GET ${one}/authorisations`]: () => ({
      status: 200,
      body: { authorisations: targets[0]?.authorisation ? [targets[0].authorisation] : [] },
    }),
    ...extra,
  });
  const app = renderApp(`/projects/${p.name}/targets${path}`);
  return { api, ...app, user: userEvent.setup() };
}

const sent = (api: ReturnType<typeof fakeApi>, method: string) =>
  api.calls.filter((c) => c.method === method).map((c) => ({ path: c.path, body: c.body }));

describe("TargetsPage", () => {
  const list = [
    target({
      authorisation_state: "authorised",
      authorisation: authorisation(),
      last_scan: { id: "5c", number: 24, created_at: "2026-12-04T08:12:00Z" },
    }),
    target({ id: "b2", name: "partner-api", authorisation_state: "scope_changed" }),
    target({ id: "b3", name: "portal", hosts: [privateHost("pending")], excluded_paths: [] }),
    target({ id: "b4", name: "lab", hosts: [privateHost("approved")], allowed_paths: ["/a"] }),
    target({ id: "b5", name: "old", hosts: [privateHost("approved"), privateHost("refused")] }),
    target({ id: "b6", name: "older", hosts: [privateHost("revoked")] }),
  ];

  it("lists the targets with their scope and state", async () => {
    setup("", project(), list);
    const row = async (name: string) =>
      (await screen.findByRole("link", { name })).closest("tr")?.textContent;
    expect(await row("staging-shop")).toContain("2 hosts · 1 excluded pathAuthorised");
    expect(await row("partner-api")).toContain("Scope changed · record again");
    expect(await row("portal")).toContain(
      "1 hostNot recordedPrivate address · waiting for an admin",
    );
    expect(await row("lab")).toContain("1 host · 1 allowed path · 1 excluded path");
    expect(await row("lab")).toContain("Private address · approved");
    expect(await row("old")).toContain("Private address · refused");
    expect(await row("older")).toContain("Private address · revoked");
    expect(await row("older")).toContain("Never scanned");
    expect(screen.getByRole("button", { name: "Add target" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "New scan" })).toBeNull();
  });

  it.each([
    ["an Analyst", project({ my_role: "analyst" })],
    ["a Viewer", project({ my_role: "viewer" })],
    ["an archived project", project(archived)],
  ])("is read-only for %s", async (_, p) => {
    setup("", p, list);
    expect(await screen.findByRole("link", { name: "View staging-shop" })).toBeTruthy();
    for (const name of ["Add target", "Edit", /^More actions/])
      expect(screen.queryByRole("button", { name })).toBeNull();
  });

  it("says who adds targets when there are none", async () => {
    const { unmount } = setup("", project(), []);
    expect(await screen.findByText("No targets yet")).toBeTruthy();
    expect(screen.getAllByRole("button", { name: "Add target" })).toHaveLength(2);
    unmount();
    setup("", project({ my_role: "viewer" }), []);
    expect(await screen.findByText(/A Manager of this project adds/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Add target" })).toBeNull();
  });

  it("can load the list again after an error", async () => {
    let fail = true;
    const { user } = setup("", project(), list, {
      [`GET ${base}`]: () => (fail ? { status: 500 } : { status: 200, body: { targets: list } }),
    });
    const again = await screen.findByRole("button", { name: "Try again" });
    fail = false;
    await user.click(again);
    expect(await screen.findByRole("link", { name: "staging-shop" })).toBeTruthy();
  });

  it("records an authorisation once the scope is confirmed", async () => {
    const { api, user } = setup("", project(), [target()], {
      [`POST ${one}/authorisations`]: () => ({ status: 201, body: target() }),
    });
    await user.click(await screen.findByRole("button", { name: "More actions for staging-shop" }));
    await user.click(screen.getByRole("menuitem", { name: "Record authorisation" }));
    const dialog = within(screen.getByRole("dialog"));
    const record = dialog.getByRole<HTMLButtonElement>("button", { name: "Record authorisation" });
    expect(dialog.getByText("api.staging.example.com:443")).toBeTruthy();
    expect(record.disabled).toBe(true);
    await user.click(dialog.getByRole("checkbox"));
    await user.type(dialog.getByLabelText("Reference · optional"), " Ticket 7 ");
    await user.click(record);
    expect(
      await screen.findByText("Authorisation recorded for staging-shop. Scans can launch."),
    ).toBeTruthy();
    expect(sent(api, "POST")).toEqual([
      { path: `${one}/authorisations`, body: { version: 1, reference: "Ticket 7" } },
    ]);
  });

  it("asks to confirm again when the scope changed meanwhile", async () => {
    const now = target({ version: 2, hosts: [host("staging.example.com"), host("new.example")] });
    let version = 0;
    const { user } = setup("", project(), [target()], {
      [`GET ${one}`]: () => ({ status: 200, body: now }),
      [`POST ${one}/authorisations`]: (_, body) => {
        version = (body as { version: number }).version;
        return version === 2
          ? { status: 201, body: now }
          : { status: 409, body: { error: "target_changed" } };
      },
    });
    await user.click(await screen.findByRole("button", { name: "More actions for staging-shop" }));
    await user.click(screen.getByRole("menuitem", { name: "Record authorisation" }));
    const dialog = within(screen.getByRole("dialog"));
    const box = dialog.getByRole<HTMLInputElement>("checkbox");
    const record = dialog.getByRole("button", { name: "Record authorisation" });
    await user.click(box);
    await user.click(record);
    expect(await dialog.findByText("new.example:443")).toBeTruthy();
    expect(dialog.getByText(/The target changed while/)).toBeTruthy();
    expect(box.checked).toBe(false);
    await user.click(box);
    await user.click(record);
    await waitFor(() => expect(version).toBe(2));
  });

  it("deletes a target, and says why when it cannot", async () => {
    let targets = [target()];
    let status = 403;
    const { api, user } = setup("", project(), targets, {
      [`GET ${base}`]: () => ({ status: 200, body: { targets } }),
      [`DELETE ${one}`]: () => {
        if (status === 403) return { status, body: { error: "forbidden" } };
        if (status === 409) return { status, body: { error: "target_in_use" } };
        targets = [];
        return { status };
      },
    });
    await user.click(await screen.findByRole("button", { name: "More actions for staging-shop" }));
    await user.click(screen.getByRole("menuitem", { name: "Delete…" }));
    await user.click(screen.getByRole("button", { name: "Delete target" }));
    expect(await screen.findByText(/Your role in this project does not allow/)).toBeTruthy();
    status = 409;
    await user.click(screen.getByRole("button", { name: "Delete target" }));
    expect(await screen.findByText(/A scan of this target is queued or running/)).toBeTruthy();
    status = 204;
    await user.click(screen.getByRole("button", { name: "Delete target" }));
    expect(await screen.findByText("No targets yet")).toBeTruthy();
    expect(sent(api, "DELETE")).toHaveLength(3);
  });
});

describe("TargetPage", () => {
  const path = `/${TARGET_ID}`;

  it("shows the scope and the authorisation that a change ended", async () => {
    const ended = authorisation({
      end: {
        by: jane,
        at: "2026-12-09T10:00:00Z",
        widened: [
          { kind: "host_added", host: { host: "shop.example.com", port: 443 } },
          { kind: "excluded_path_removed", path: "/admin" },
        ],
      },
    });
    const older = authorisation({ id: "c2", reference: "Ticket 1" });
    const t = target({ authorisation_state: "scope_changed", authorisation: ended });
    const { user } = setup(path, project({ my_role: "analyst" }), [t], {
      [`GET ${one}/authorisations`]: () => ({
        status: 200,
        body: { authorisations: [ended, older] },
      }),
    });
    expect(await screen.findByText("staging.example.com:443")).toBeTruthy();
    expect(screen.getByText("Whole host, every path")).toBeTruthy();
    expect(
      screen.getByText(/added host shop.example.com:443, removed excluded path \/admin/),
    ).toBeTruthy();
    expect(screen.getByText("Contract ACME-2027-014")).toBeTruthy();
    expect(screen.getByText(/You can read this target/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Record authorisation" })).toBeNull();
    expect(screen.queryByText("Ticket 1")).toBeNull();
    await user.click(await screen.findByRole("button", { name: "Previous records (1)" }));
    expect(screen.getByText("Ticket 1")).toBeTruthy();
  });

  it("says that a host is the computer where whisker runs", async () => {
    setup(path, project(), [
      target({
        hosts: [
          host("localhost", 3000, { status: "private", approval: "pending", this_computer: true }),
        ],
      }),
    ]);
    expect(
      await screen.findByText("localhost:3000 is the computer where whisker runs."),
    ).toBeTruthy();
  });

  it("says what was found about the hosts", async () => {
    setup(path, project(), [
      target({
        hosts: [
          host("gone.example.com", 443, { status: "unresolved" }),
          privateHost("pending"),
          host("10.0.0.7", 80, { status: "private", approval: "pending" }),
          host("b.example", 443, { status: "unchecked" }),
        ],
      }),
    ]);
    expect(await screen.findByText(/gone.example.com:443 did not resolve/)).toBeTruthy();
    expect(
      screen.getByText("portal.internal.example.com:8080 resolves to a private address."),
    ).toBeTruthy();
    expect(screen.getByText("10.0.0.7:80 is a private address.")).toBeTruthy();
    expect(screen.getByText(/have not been checked/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Ask again" })).toBeNull();
  });

  it("shows the sign-in hosts apart, with what was found about them", async () => {
    const t = target({
      sign_in_hosts: [host("login.example.com"), privateHost("pending")],
      authorisation: authorisation({
        scope: {
          ...authorisation().scope,
          sign_in_hosts: [{ host: "login.example.com", port: 443 }],
        },
      }),
    });
    const { user } = setup(`/${TARGET_ID}`, project(), [t]);
    const title = await screen.findByRole("heading", { name: "Sign-in hosts · sign-in only" });
    const card = within(title.closest("section") as HTMLElement);
    expect(card.getByText("login.example.com:443")).toBeTruthy();
    expect(card.getByRole("link", { name: "Edit sign-in hosts" }).getAttribute("href")).toBe(
      `/projects/acme-webshop/targets/${TARGET_ID}/edit`,
    );
    expect(screen.getByText("Private address · waiting for an admin")).toBeTruthy();
    expect(screen.getByText(/portal.internal.example.com:8080 resolves to a private/)).toBeTruthy();
    expect(screen.getByText("1 host · 1 sign-in host · 1 excluded path")).toBeTruthy();
    // Who records the authorisation sees them too.
    await user.click(screen.getByRole("button", { name: "Record authorisation" }));
    expect(within(screen.getByRole("dialog")).getByText("login.example.com:443")).toBeTruthy();
  });

  it("lets a Manager ask again after a refusal", async () => {
    let t = target({ hosts: [privateHost("refused", "Production network")] });
    const { api, user } = setup(path, project(), [t], {
      [`GET ${one}`]: () => ({ status: 200, body: t }),
      [`POST ${one}/address-requests`]: () => {
        t = target({ hosts: [privateHost("pending")] });
        return { status: 200, body: t };
      },
    });
    expect(await screen.findByText(/Reason: “Production network”/)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Ask again" }));
    expect(await screen.findByText("Private address · waiting for an admin")).toBeTruthy();
    expect(sent(api, "POST")).toHaveLength(1);
  });

  it("does not offer it to a Viewer, and tells a missing target", async () => {
    const t = target({ hosts: [privateHost("revoked")] });
    const { unmount } = setup(path, project({ my_role: "viewer" }), [t]);
    expect(await screen.findByText(/An admin revoked the approval/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Ask again" })).toBeNull();
    unmount();
    setup(path, project(), [], {
      [`GET ${one}`]: () => ({ status: 404, body: { error: "not found" } }),
    });
    expect(await screen.findByText("This target does not exist.")).toBeTruthy();
  });
});

describe("the scans of a target", () => {
  const scans = `/api/v1/projects/${PROJECT_ID}/scans`;

  it("shows the last one in the list", async () => {
    const last_scan = { id: "5c1c", number: 24, created_at: "2026-12-04T08:12:00Z" };
    setup("", project({ my_role: "viewer" }), [target({ last_scan })]);
    const link = await screen.findByRole("link", { name: "#24" });
    expect(link.getAttribute("href")).toBe("/projects/acme-webshop/scans/5c1c");
    expect(link.closest("td")?.textContent).toMatch(/^#24 · 04 Dec 2026, /);
  });

  it("lists the newest ones in the page of the target, for a Viewer too", async () => {
    const { api } = setup(`/${TARGET_ID}`, project({ my_role: "viewer" }), [target()], {
      [`GET ${scans}`]: () => ({
        status: 200,
        body: { scans: [targetScan({ intensity: "full" })], total: 1, launchers: [] },
      }),
    });
    const row = (await screen.findByRole("link", { name: "#13" })).closest("tr");
    expect(row?.textContent).toMatch(/^#13FullDone19 Dec 2026, /);
    const call = api.calls.find((c) => c.path === scans);
    expect(call?.search).toBe(`?target_id=${TARGET_ID}&limit=5`);
  });

  it("opens New scan with the target, for Managers", async () => {
    const { user, router } = setup("", project(), [target()]);
    await user.click(await screen.findByRole("button", { name: "More actions for staging-shop" }));
    await user.click(screen.getByRole("menuitem", { name: "New scan with this target" }));
    expect(router.state.location.pathname).toBe("/projects/acme-webshop/scans/new");
    expect(router.state.location.search).toBe(`?target=${TARGET_ID}`);
  });

  it("says that scans can launch only when nothing else stops them", () => {
    expect(recordedText("a", [host("a.example")])).toBe(
      "Authorisation recorded for a. Scans can launch.",
    );
    expect(recordedText("a", [privateHost("approved")])).toContain("Scans can launch");
    for (const h of [privateHost("pending"), host("a.example", 443, { status: "unchecked" })])
      expect(recordedText("a", [host("b.example"), h])).toBe("Authorisation recorded for a.");
  });
});
