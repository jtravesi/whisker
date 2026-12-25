import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { setSession } from "../api/client.ts";
import type { Project } from "../features/projects/format.ts";
import type { Target } from "../features/targets/format.ts";
import { adminUser, fakeApi } from "../test/fakeApi.ts";
import { project, PROJECT_ID, regularUser, stubDialogs } from "../test/projects.ts";
import { renderApp } from "../test/render.tsx";
import { address, authorisation, privateHost, target, TARGET_ID } from "../test/targets.ts";

stubDialogs();

afterEach(() => {
  setSession(null);
  vi.unstubAllGlobals();
});

const base = `/api/v1/projects/${PROJECT_ID}/targets`;
const one = `${base}/${TARGET_ID}`;

function setup(
  path: string,
  extra: Parameters<typeof fakeApi>[0] = {},
  t: Target = target(),
  p: Project = project(),
) {
  const api = fakeApi({
    "GET /api/v1/auth/me": () => ({ status: 200, body: regularUser }),
    "GET /api/v1/projects": () => ({ status: 200, body: { projects: [p] } }),
    [`GET ${base}`]: () => ({ status: 200, body: { targets: [t] } }),
    [`GET ${one}`]: () => ({ status: 200, body: t }),
    [`GET ${one}/authorisations`]: () => ({ status: 200, body: { authorisations: [] } }),
    ...extra,
  });
  const app = renderApp(`/projects/${p.name}/targets/${path}`);
  return { api, ...app, user: userEvent.setup() };
}

const bodies = (api: ReturnType<typeof fakeApi>, method: string) =>
  api.calls.filter((c) => c.method === method).map((c) => c.body);
const save = () => screen.getByRole("button", { name: "Save target" });
const invalid = (error: string, fields: unknown[]) => ({ status: 400, body: { error, fields } });

describe("New target", () => {
  it("sends the host of the start URL and leaves empty rows out", async () => {
    const { api, router, user } = setup("new", {
      [`POST ${base}`]: () => ({ status: 201, body: target() }),
    });
    await user.type(await screen.findByLabelText("Name"), "shop");
    await user.type(screen.getByLabelText("Start URL"), "https://Shop.example.com/");
    const hosts = () => screen.getAllByLabelText<HTMLInputElement>("Host");
    expect(hosts()[0]?.value).toBe("shop.example.com");
    expect(hosts()[0]?.readOnly).toBe(true);
    expect(
      screen.getByRole<HTMLButtonElement>("button", { name: "Remove host shop.example.com" })
        .disabled,
    ).toBe(true);
    await user.click(screen.getByRole("button", { name: "Add host" }));
    await user.click(screen.getByRole("button", { name: "Add host" }));
    await user.type(hosts()[2] as HTMLElement, "api.example.com");
    await user.click(screen.getByRole("button", { name: "Add excluded path" }));
    await user.type(screen.getByLabelText("Excluded path"), "/logout");
    await user.click(screen.getByRole("button", { name: "Add allowed path" }));
    await user.click(screen.getByRole("button", { name: "Add sign-in host" }));
    await user.click(screen.getByRole("button", { name: "Add sign-in host" }));
    await user.type(
      screen.getAllByLabelText("Sign-in host")[1] as HTMLElement,
      "Login.example.com",
    );
    const port = screen.getAllByLabelText("Port").at(-1) as HTMLElement;
    await user.clear(port);
    await user.type(port, "8443");
    // The preview follows the form.
    expect(screen.getByText("api.example.com:443")).toBeTruthy();
    expect(screen.getByText("Whole host, every path")).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Sign-in hosts · sign-in only" })).toBeTruthy();
    expect(screen.getByText("login.example.com:8443")).toBeTruthy();
    await user.click(save());
    await waitFor(() =>
      expect(router.state.location.pathname).toBe(`/projects/acme-webshop/targets/${TARGET_ID}`),
    );
    expect(bodies(api, "POST")).toEqual([
      {
        name: "shop",
        start_url: "https://Shop.example.com/",
        hosts: [
          { host: "shop.example.com", port: 443 },
          { host: "api.example.com", port: 443 },
        ],
        sign_in_hosts: [{ host: "login.example.com", port: 8443 }],
        allowed_paths: [],
        excluded_paths: ["/logout"],
        max_requests_per_second: 10,
        accept_invalid_certificates: false,
      },
    ]);
  });

  it("puts each error next to its field, and forgets it when it is corrected", async () => {
    const { user } = setup("new", {
      [`POST ${base}`]: () =>
        invalid("invalid_target", [
          { field: "name", reason: "invalid" },
          { field: "hosts", index: 0, reason: "address_not_allowed" },
          { field: "hosts", index: 1, reason: "address_not_allowed" },
          { field: "excluded_paths", index: 0, reason: "invalid" },
          { field: "max_requests_per_second", reason: "out_of_range" },
        ]),
    });
    await user.type(await screen.findByLabelText("Start URL"), "http://localhost/");
    // An empty row first: the errors skip it.
    await user.click(screen.getByRole("button", { name: "Add host" }));
    await user.click(screen.getByRole("button", { name: "Add host" }));
    await user.type(screen.getAllByLabelText("Host")[2] as HTMLElement, "169.254.169.254");
    await user.click(screen.getByRole("button", { name: "Add excluded path" }));
    await user.type(screen.getByLabelText("Excluded path"), "logout");
    await user.click(save());
    const wrong = async (text: string | RegExp) =>
      (await screen.findByText(text)).closest("div")?.querySelector("[aria-invalid=true]");
    expect(await wrong("localhost:80 has an address that can never be scanned.")).toBe(
      screen.getAllByLabelText("Host")[0],
    );
    expect(await wrong("169.254.169.254:80 can never be scanned.")).toBe(
      screen.getAllByLabelText("Host")[2],
    );
    expect(await wrong(/Enter a path that starts with/)).toBe(
      screen.getByLabelText("Excluded path"),
    );
    expect(screen.getByText("Enter a number from 1 to 50.")).toBeTruthy();
    expect(screen.getByText("Fix 5 fields before saving.")).toBeTruthy();
    await user.type(screen.getByLabelText("Name"), "x");
    await user.type(screen.getByLabelText("Start URL"), "a");
    expect(screen.getByText("Fix 3 fields before saving.")).toBeTruthy();
  });

  it("puts the errors of the sign-in hosts next to them", async () => {
    const { user } = setup("new", {
      [`POST ${base}`]: () =>
        invalid("invalid_target", [
          { field: "sign_in_hosts", index: 0, reason: "duplicate" },
          { field: "sign_in_hosts", index: 1, reason: "address_not_allowed" },
        ]),
    });
    await user.type(await screen.findByLabelText("Start URL"), "https://a.example/");
    const add = screen.getByRole<HTMLButtonElement>("button", { name: "Add sign-in host" });
    // An empty row first: the errors skip it.
    for (let i = 0; i < 10; i++) await user.click(add);
    expect(add.disabled).toBe(true);
    const inputs = screen.getAllByLabelText("Sign-in host");
    await user.type(inputs[1] as HTMLElement, "a.example");
    await user.type(inputs[2] as HTMLElement, "169.254.169.254");
    await user.click(save());
    const wrong = async (text: string) =>
      (await screen.findByText(text)).closest("div")?.querySelector("[aria-invalid=true]");
    expect(await wrong("a.example:443 is already a host of this target.")).toBe(inputs[1]);
    expect(await wrong("169.254.169.254:443 can never be used.")).toBe(inputs[2]);
    await user.click(screen.getByRole("button", { name: "Remove sign-in host a.example" }));
    expect(screen.getByText("Fix 1 field before saving.")).toBeTruthy();
  });

  it("asks for a valid URL once, without a host yet", async () => {
    const { user } = setup("new", {
      [`POST ${base}`]: () =>
        invalid("invalid_target", [
          { field: "start_url", reason: "invalid" },
          { field: "hosts", reason: "out_of_range" },
        ]),
    });
    await user.type(await screen.findByLabelText("Start URL"), "htp//staging.example");
    expect(screen.queryByLabelText("Host")).toBeNull();
    await user.click(save());
    expect(await screen.findByText(/Enter a full URL/)).toBeTruthy();
    expect(screen.getByText("Fix 1 field before saving.")).toBeTruthy();
  });

  it.each([
    ["name_taken", 409, "Another target of this project has this name."],
    ["target_limit", 409, /already has 50 targets/],
    ["resolver_unavailable", 503, /could not look up the hosts/],
    ["internal", 500, /The target was not saved. Check your connection/],
  ])("keeps what was written after %s", async (error, status, text) => {
    const { user } = setup("new", {
      [`POST ${base}`]: () => ({ status, body: { error } }),
    });
    await user.type(await screen.findByLabelText("Name"), "shop");
    await user.click(save());
    expect(await screen.findByText(text)).toBeTruthy();
    expect(screen.getByLabelText<HTMLInputElement>("Name").value).toBe("shop");
  });

  it.each([
    ["an Analyst", project({ my_role: "analyst" })],
    ["an archived project", project({ archived_at: "2026-12-05T10:00:00Z" })],
  ])("is not for %s", async (_, p) => {
    const { router } = setup("new", {}, target(), p);
    await waitFor(() =>
      expect(router.state.location.pathname).toBe("/projects/acme-webshop/targets"),
    );
  });
});

describe("Edit target", () => {
  const authorised = target({ authorisation_state: "authorised", authorisation: authorisation() });
  const edit = `${TARGET_ID}/edit`;

  it("warns about a wider scope and asks before ending the authorisation", async () => {
    const { api, router, user } = setup(
      edit,
      {
        [`PUT ${one}`]: (_, body) =>
          (body as { end_authorisation: boolean }).end_authorisation
            ? { status: 200, body: target({ version: 2 }) }
            : {
                status: 409,
                body: {
                  error: "scope_widened",
                  widened: [{ kind: "host_added", host: { host: "shop.example.com", port: 443 } }],
                },
              },
      },
      authorised,
    );
    await user.click(await screen.findByRole("button", { name: "Add host" }));
    expect(screen.queryByText(/widens the scope/)).toBeNull();
    await user.type(screen.getAllByLabelText("Host")[2] as HTMLElement, "shop.example.com");
    expect(screen.getByText("New host · widens the scope")).toBeTruthy();
    expect(screen.getByText(/\(added host shop.example.com:443\)/)).toBeTruthy();
    await user.click(save());
    const dialog = within(await screen.findByRole("dialog", { name: "Save a wider scope?" }));
    expect(dialog.getByText("shop.example.com:443")).toBeTruthy();
    await user.click(dialog.getByRole("button", { name: "Save and end authorisation" }));
    await waitFor(() => expect(router.state.location.pathname).not.toContain("/edit"));
    expect(bodies(api, "PUT")).toMatchObject([
      { version: 1, end_authorisation: false },
      { version: 1, end_authorisation: true },
    ]);
  });

  it("warns that a sign-in host ends the authorisation, unless it was allowed already", async () => {
    const { user } = setup(edit, {}, authorised);
    await user.click(await screen.findByRole("button", { name: "Add sign-in host" }));
    const input = screen.getByLabelText("Sign-in host");
    await user.type(input, "login.example.com");
    expect(screen.getByText("New sign-in host")).toBeTruthy();
    expect(screen.queryByText("New host · widens the scope")).toBeNull();
    expect(screen.getByText("Adding a sign-in host ends the authorisation.")).toBeTruthy();
    expect(screen.getByText(/\(added sign-in host login.example.com:443\)/)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Remove host api.staging.example.com" }));
    await user.clear(input);
    await user.type(input, "api.staging.example.com");
    expect(screen.queryByText(/ends the authorisation|widens the scope/)).toBeNull();
  });

  it("keeps every host when the start URL moves to another one of them", async () => {
    const { api, user } = setup(
      edit,
      { [`PUT ${one}`]: () => ({ status: 200, body: authorised }) },
      authorised,
    );
    const url = await screen.findByLabelText("Start URL");
    await user.clear(url);
    await user.type(url, "https://api.staging.example.com/");
    expect(screen.queryByText(/widens the scope/)).toBeNull();
    await user.click(save());
    await waitFor(() =>
      expect(bodies(api, "PUT")).toMatchObject([
        {
          hosts: [
            { host: "api.staging.example.com", port: 443 },
            { host: "staging.example.com", port: 443 },
          ],
        },
      ]),
    );
  });

  it("cannot be edited while it is saved, nor bring back who left", async () => {
    let answer: (r: { status: number; body: unknown }) => void = () => undefined;
    const { router, user } = setup(edit, {
      [`PUT ${one}`]: () => new Promise((resolve) => (answer = resolve)),
    });
    await screen.findByLabelText("Name");
    await user.click(save());
    expect(screen.getByLabelText("Name").matches(":disabled")).toBe(true);
    expect(screen.getByRole("button", { name: "Cancel" }).matches(":disabled")).toBe(true);
    await user.click(screen.getByRole("link", { name: "Targets", current: "page" }));
    expect(await screen.findByRole("button", { name: "Add target" })).toBeTruthy();
    answer({ status: 200, body: target({ version: 2, name: "saved" }) });
    await new Promise((r) => setTimeout(r, 50));
    expect(router.state.location.pathname).toBe("/projects/acme-webshop/targets");
  });

  it("does not warn when nothing is authorised", async () => {
    const { user } = setup(edit);
    await user.click(await screen.findByRole("button", { name: "Remove excluded path /logout" }));
    expect(screen.queryByText(/widens the scope/)).toBeNull();
  });

  it("keeps what was written when someone else changed the target", async () => {
    let now = target();
    const { user } = setup(edit, {
      [`GET ${one}`]: () => ({ status: 200, body: now }),
      [`PUT ${one}`]: () => {
        now = target({ version: 2, name: "renamed" });
        return { status: 409, body: { error: "target_changed" } };
      },
    });
    const name = () => screen.getByLabelText<HTMLInputElement>("Name");
    await screen.findByLabelText("Name");
    await user.clear(name());
    await user.type(name(), "mine");
    await user.click(save());
    const load = await screen.findByRole("button", { name: /load the current version/ });
    expect(name().value).toBe("mine");
    await user.click(load);
    await waitFor(() => expect(name().value).toBe("renamed"));
  });
});

describe("Approving on save", () => {
  const LIST = "/api/v1/private-addresses";
  const saved = target({ hosts: [privateHost("pending")] });
  const portal = address();
  const here = address({
    id: "d2",
    host: "localhost",
    port: 3000,
    address: "127.0.0.1",
    requested_by: { id: "u2", username: "mlopez" },
    this_computer: true,
  });

  function saveAs(me: typeof adminUser, extra: Parameters<typeof fakeApi>[0] = {}) {
    let pending = [portal, here];
    const approve = (id: string) => () => {
      pending = pending.filter((a) => a.id !== id);
      return { status: 200, body: portal };
    };
    return setup(
      `${TARGET_ID}/edit`,
      {
        "GET /api/v1/auth/me": () => ({ status: 200, body: me }),
        [`GET ${LIST}`]: () => ({
          status: 200,
          body: { pending, pending_total: pending.length, approved: [], approved_total: 0 },
        }),
        [`PUT ${one}`]: () => ({ status: 200, body: saved }),
        [`POST ${LIST}/${portal.id}/approve`]: approve(portal.id),
        [`POST ${LIST}/${here.id}/approve`]: approve(here.id),
        ...extra,
      },
      saved,
    );
  }
  const approvals = (api: ReturnType<typeof fakeApi>) =>
    api.calls.filter((c) => c.method === "POST").map((c) => c.path);

  it("offers an admin all that waits in this target", async () => {
    const { api, router, user } = saveAs(adminUser);
    await user.click(await screen.findByRole("button", { name: "Save target" }));
    const dialog = within(
      await screen.findByRole("dialog", { name: "Approve 2 private addresses?" }),
    );
    for (const text of ["10.20.4.15", "This computer", /^jdoe · /, /^mlopez · /])
      expect(dialog.getByText(text)).toBeTruthy();
    expect(
      api.calls.some((c) => c.path === LIST && c.search.includes(`target_id=${TARGET_ID}`)),
    ).toBe(true);
    await user.click(dialog.getByRole("button", { name: "Approve addresses" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(approvals(api)).toEqual([`${LIST}/${portal.id}/approve`, `${LIST}/${here.id}/approve`]);
    expect(router.state.location.state).toBeNull();
  });

  it("leaves them waiting when the admin cancels", async () => {
    const { api, router, user } = saveAs(adminUser);
    await user.click(await screen.findByRole("button", { name: "Save target" }));
    await user.click(
      within(await screen.findByRole("dialog")).getByRole("button", { name: "Cancel" }),
    );
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(approvals(api)).toEqual([]);
    expect(router.state.location.state).toBeNull();
  });

  it("keeps the one that could not be approved", async () => {
    const { api, user } = saveAs(adminUser, {
      [`POST ${LIST}/${portal.id}/approve`]: () => ({ status: 500, body: { error: "internal" } }),
    });
    await user.click(await screen.findByRole("button", { name: "Save target" }));
    await user.click(
      within(await screen.findByRole("dialog")).getByRole("button", { name: "Approve addresses" }),
    );
    const dialog = within(await screen.findByRole("dialog", { name: "Approve 10.20.4.15?" }));
    expect(dialog.getByText(/could not be saved/)).toBeTruthy();
    expect(dialog.queryByText("This computer")).toBeNull();
    expect(approvals(api)).toHaveLength(2);
  });

  it("cannot be cancelled while it approves", async () => {
    let answer: (r: { status: number; body: unknown }) => void = () => undefined;
    const { api, user } = saveAs(adminUser, {
      [`POST ${LIST}/${portal.id}/approve`]: () => new Promise((resolve) => (answer = resolve)),
    });
    await user.click(await screen.findByRole("button", { name: "Save target" }));
    const dialog = within(await screen.findByRole("dialog"));
    await user.click(dialog.getByRole("button", { name: "Approve addresses" }));
    expect(dialog.getByRole<HTMLButtonElement>("button", { name: "Cancel" }).disabled).toBe(true);
    answer({ status: 200, body: portal });
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(approvals(api)).toHaveLength(2);
  });

  it("offers nothing to a Manager", async () => {
    const { api, router, user } = saveAs(regularUser);
    await user.click(await screen.findByRole("button", { name: "Save target" }));
    await waitFor(() => expect(router.state.location.pathname).not.toContain("edit"));
    expect(await screen.findByText(/An admin of whisker must approve it/)).toBeTruthy();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(api.calls.some((c) => c.path === LIST)).toBe(false);
  });

  it("says that a port of this computer is whisker itself", async () => {
    const { user } = saveAs(adminUser, {
      [`PUT ${one}`]: () =>
        invalid("invalid_target", [{ field: "hosts", index: 0, reason: "whisker_itself" }]),
    });
    await user.click(await screen.findByRole("button", { name: "Save target" }));
    expect(await screen.findByText(/is whisker itself, which can never be scanned/)).toBeTruthy();
  });
});
