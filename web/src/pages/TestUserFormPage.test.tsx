import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { setSession } from "../api/client.ts";
import type { Project } from "../features/projects/format.ts";
import type { Target } from "../features/targets/format.ts";
import type { TestUser } from "../features/testusers/format.ts";
import { fakeApi } from "../test/fakeApi.ts";
import { project, PROJECT_ID, regularUser, stubDialogs } from "../test/projects.ts";
import { renderApp } from "../test/render.tsx";
import { authorisation, host, target, TARGET_ID } from "../test/targets.ts";
import { credential, TEST_USER_ID, testUser } from "../test/testusers.ts";

stubDialogs();

afterEach(() => {
  setSession(null);
  vi.unstubAllGlobals();
});

const targetPath = `/api/v1/projects/${PROJECT_ID}/targets/${TARGET_ID}`;
const base = `${targetPath}/test-users`;
const one = `${base}/${TEST_USER_ID}`;
const LOGIN = "https://staging.example.com/login";

function setup(
  page: string,
  {
    routes = {},
    users = [testUser()],
    t = target(),
    p = project(),
  }: {
    routes?: Parameters<typeof fakeApi>[0];
    users?: TestUser[];
    t?: Target;
    p?: Project;
  } = {},
) {
  const api = fakeApi({
    "GET /api/v1/auth/me": () => ({ status: 200, body: regularUser }),
    "GET /api/v1/projects": () => ({ status: 200, body: { projects: [p] } }),
    [`GET ${targetPath}`]: () => ({ status: 200, body: t }),
    [`GET ${targetPath}/authorisations`]: () => ({ status: 200, body: { authorisations: [] } }),
    [`GET ${base}`]: () => ({ status: 200, body: { test_users: users } }),
    [`GET ${one}`]: () => ({ status: 200, body: users[0] }),
    [`POST ${base}`]: () => ({ status: 201, body: testUser() }),
    [`PUT ${one}`]: () => ({ status: 200, body: testUser({ version: 4 }) }),
    ...routes,
  });
  const app = renderApp(`/projects/${p.name}/targets/${TARGET_ID}${page}`);
  return { api, ...app, user: userEvent.setup() };
}

const NEW = "/test-users/new";
const EDIT = `/test-users/${TEST_USER_ID}/edit`;
const sent = (api: ReturnType<typeof fakeApi>, method: string) =>
  api.calls.filter((c) => c.method === method).map((c) => c.body);
const save = () => screen.getByRole("button", { name: "Save" });
const field = (name: string) => screen.getByLabelText<HTMLInputElement>(name);
const invalid = (...fields: unknown[]) => ({
  status: 400,
  body: { error: "invalid_test_user", fields },
});
const START = { host: "staging.example.com", port: 443 };

describe("Test users of a target", () => {
  const panel = () => screen.findByRole("region", { name: /^Test users/ });

  it("lets a Manager add one, up to two", async () => {
    const { user, router } = setup("", { users: [] });
    expect(await screen.findByText("No test users yet")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Add test user" }));
    expect(router.state.location.pathname).toMatch(/test-users\/new$/);
  });

  it("does not offer a third one, and says why", async () => {
    const admin = testUser({ id: "x", name: "Admin", method: "oauth2" });
    setup("", { users: [testUser(), admin] });
    const p = within(await panel());
    expect(await p.findByText("Test users · 2 of 2")).toBeTruthy();
    expect(p.getByText("OAuth 2.0")).toBeTruthy();
    expect(p.getAllByText("Not tested")).toHaveLength(2);
    const add = p.getByRole<HTMLButtonElement>("button", { name: "Add test user" });
    expect(add.disabled).toBe(true);
    expect(p.getByText("Two test users at most. Delete one to add another.")).toBeTruthy();
  });

  it.each([
    ["an Analyst", project({ my_role: "analyst" }), "You can run the login test.", 1],
    ["a Viewer", project({ my_role: "viewer" }), "You can see test users", 0],
    ["an archived project", project({ archived_at: "2026-12-04T10:00:00Z" }), "", 0],
  ])("is read-only for %s", async (_, p, explained, tests) => {
    const { api } = setup("", { p });
    const list = within(await panel());
    expect(await list.findByText("Customer")).toBeTruthy();
    // An Analyst runs the login test, and changes nothing.
    expect(list.queryAllByRole("button")).toHaveLength(tests);
    expect(list.queryAllByRole("button", { name: /^Test login/ })).toHaveLength(tests);
    const note = list.queryByText(/^You can/)?.textContent ?? "";
    expect(note.slice(0, explained.length || 1)).toBe(explained);
    // The settings are only for Managers.
    expect(api.calls.some((c) => c.path === one)).toBe(false);
  });

  it.each([
    ["running", "running"],
    ["cancelled", "stopping"],
  ] as const)("cannot change one that a scan uses, and says which: %s", async (status, text) => {
    const busy = { ...testUser(), in_use_by: { id: "s26", number: 26, status } };
    setup("", { users: [busy] });
    const list = within(await panel());
    expect(await list.findByText("In use · scan #26")).toBeTruthy();
    expect(list.getByText(/^Customer:/).parentElement?.textContent).toBe(
      `Customer: In use by scan #26 (${text}). Test login, Edit and Delete return when it ends.`,
    );
    for (const name of ["Test login as Customer", "Edit Customer", "Delete Customer"])
      expect(list.getByRole<HTMLButtonElement>("button", { name }).disabled).toBe(true);
    expect(list.getByRole("link", { name: "scan #26" }).getAttribute("href")).toBe(
      "/projects/acme-webshop/scans/s26",
    );
  });

  it("says who adds them when there are none", async () => {
    setup("", { users: [], p: project({ my_role: "viewer" }) });
    expect(await screen.findByText("A Manager of this project adds them.")).toBeTruthy();
  });

  it("deletes one after saying what is lost", async () => {
    let users = [testUser()];
    const { api, user } = setup("", {
      routes: {
        [`GET ${base}`]: () => ({ status: 200, body: { test_users: users } }),
        [`DELETE ${one}`]: () => {
          users = [];
          return { status: 204 };
        },
      },
    });
    await user.click(await screen.findByRole("button", { name: "Delete Customer" }));
    const dialog = within(screen.getByRole("dialog", { name: "Delete test user Customer?" }));
    expect(dialog.getByText(/still say they were found as Customer/)).toBeTruthy();
    await user.click(dialog.getByRole("button", { name: "Delete test user" }));
    expect(await screen.findByText("No test users yet")).toBeTruthy();
    expect(sent(api, "DELETE")).toHaveLength(1);
  });

  it("offers to load them again", async () => {
    let fail = true;
    const { user } = setup("", {
      routes: {
        [`GET ${base}`]: () =>
          fail ? { status: 500 } : { status: 200, body: { test_users: [testUser()] } },
      },
    });
    const again = await screen.findByRole("button", { name: "Try again" });
    fail = false;
    await user.click(again);
    expect(await screen.findByText("Customer")).toBeTruthy();
  });

  it("says that the credentials cannot be read", async () => {
    setup("", { users: [testUser({ credentials_readable: false })] });
    expect(await screen.findByText("Credentials cannot be read")).toBeTruthy();
  });
});

describe("New test user", () => {
  it("adds one with a login page and goes back to the target", async () => {
    const { api, user, router } = setup(NEW);
    await user.type(await screen.findByLabelText("Name"), " Admin ");
    await user.type(field("Login page URL"), LOGIN);
    await user.type(field("User name"), "test-admin");
    await user.type(field("Password"), "s3cret");
    // The browser must not fill it with the password of whisker.
    expect(field("Password").type).toBe("password");
    expect(field("Password").autocomplete).toBe("new-password");
    const summary = screen.getByText("Sends credentials to").parentElement;
    expect(summary?.textContent).toContain("staging.example.com:443");
    await user.click(save());
    await waitFor(() => expect(router.state.location.pathname).toMatch(/b1$/));
    expect(sent(api, "POST")).toEqual([
      {
        name: "Admin",
        method: "login_page",
        settings: { username: "test-admin", login_page: { url: LOGIN } },
        credentials: { password: "s3cret" },
      },
    ]);
  });

  it("sends the steps of a login page", async () => {
    const { api, user } = setup(NEW);
    await user.click(await screen.findByRole("button", { name: "Add steps" }));
    expect(screen.getByText("3 of 20 · run in order, after the page opens")).toBeTruthy();
    await user.type(field("Selector of step 1"), "#user");
    await user.type(field("Selector of step 2"), "#pass");
    await user.selectOptions(field("Step 3"), "Type another value");
    await user.type(field("Selector of step 3"), "#company");
    await user.type(field("Value of step 3"), "acme");
    await user.click(screen.getByRole("button", { name: "Add step" }));
    await user.selectOptions(field("Step 4"), "Wait");
    await user.click(screen.getByRole("button", { name: "Add step" }));
    await user.selectOptions(field("Step 5"), "Press Enter");
    await user.click(save());
    await waitFor(() => expect(sent(api, "POST")).toHaveLength(1));
    expect(sent(api, "POST")[0]).toMatchObject({
      settings: {
        login_page: {
          steps: [
            { action: "username", selector: "#user" },
            { action: "password", selector: "#pass" },
            { action: "value", selector: "#company" },
            { action: "wait", seconds: 2 },
            { action: "enter" },
          ],
        },
      },
      credentials: { step_values: ["acme"] },
    });
  });

  it("suggests Login page for the methods that sign in without a browser", async () => {
    const { user } = setup(NEW);
    const text = /For a single-page app, use Login page/;
    for (const [name, shown] of [
      ["Login page", false],
      ["Login request", true],
      ["OAuth 2.0", true],
      ["HTTP authentication", false],
      ["Token or cookie", true],
      ["Recorded script", false],
      ["Client certificate", false],
    ] as const) {
      await user.click(await screen.findByRole("radio", { name }));
      expect(screen.queryByText(text) !== null, name).toBe(shown);
    }
  });

  it("sends a login request with its marks", async () => {
    const { api, user } = setup(NEW);
    await user.click(await screen.findByRole("radio", { name: "Login request" }));
    await user.type(field("Request URL"), "https://staging.example.com/api/login");
    // The example follows the format until someone writes a body.
    const body = field("Body of the request");
    expect(body.value).toContain('"password": "{{password}}"');
    await user.click(screen.getByRole("radio", { name: "Form" }));
    expect(body.value).toBe("username={{username}}&password={{password}}");
    await user.type(body, "&otp=");
    await user.click(screen.getByRole("button", { name: "Insert code" }));
    await user.click(screen.getByRole("radio", { name: "JSON" }));
    expect(body.value).toBe("username={{username}}&password={{password}}&otp={{code}}");
    await user.click(screen.getByRole("radio", { name: "Form" }));
    await user.click(screen.getByRole("checkbox", { name: "The answer is a token" }));
    await user.click(save());
    await waitFor(() => expect(sent(api, "POST")).toHaveLength(1));
    expect(sent(api, "POST")[0]).toMatchObject({
      method: "login_request",
      settings: {
        login_request: {
          http_method: "POST",
          url: "https://staging.example.com/api/login",
          format: "form",
          body: "username={{username}}&password={{password}}&otp={{code}}",
          token: { location: "$.access_token", header: "Authorization: Bearer {{token}}" },
        },
      },
    });
  });

  it("asks for a user name with OAuth only for the password grant", async () => {
    const { user } = setup(NEW);
    await user.click(await screen.findByRole("radio", { name: "OAuth 2.0" }));
    expect(screen.queryByLabelText("User name")).toBeNull();
    // It has nowhere to type a one-time code.
    expect(screen.queryByText("One-time code · optional")).toBeNull();
    await user.click(screen.getByRole("radio", { name: "Password" }));
    expect(field("User name")).toBeTruthy();
    expect(field("Client secret").type).toBe("password");
  });

  it("asks for the domain only with NTLM", async () => {
    const { user } = setup(NEW);
    await user.click(await screen.findByRole("radio", { name: "HTTP authentication" }));
    expect(screen.queryByLabelText("Domain · NTLM only")).toBeNull();
    await user.selectOptions(field("Scheme"), "NTLM");
    expect(field("Domain · NTLM only")).toBeTruthy();
  });

  it("sends pasted headers and cookies only to allowed hosts", async () => {
    const t = target({ sign_in_hosts: [host("login.example.com")] });
    const { api, user } = setup(NEW, { t });
    await user.click(await screen.findByRole("radio", { name: "Token or cookie" }));
    const exp = Math.floor(Date.now() / 1000) + 90 * 60;
    const jwt = `Bearer h.${btoa(JSON.stringify({ exp }))}.s`;
    await user.click(field("Value 1"));
    await user.paste(jwt);
    expect(screen.getByText(/The token expires .* A long scan may lose the session/)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Add header or cookie" }));
    await user.selectOptions(field("Kind 2"), "Cookie");
    await user.type(field("Name 2"), "sid");
    await user.type(field("Value 2"), "abc");
    expect(screen.queryByRole("checkbox", { name: "login.example.com:443" })).toBeNull();
    await user.click(screen.getByRole("checkbox", { name: "api.staging.example.com:443" }));
    await user.click(save());
    await waitFor(() => expect(sent(api, "POST")).toHaveLength(1));
    expect(sent(api, "POST")[0]).toMatchObject({
      settings: {
        token: {
          items: [
            { kind: "header", name: "Authorization" },
            { kind: "cookie", name: "sid" },
          ],
          hosts: [START, { host: "api.staging.example.com", port: 443 }],
        },
      },
      credentials: { token_values: [jwt, "abc"] },
    });
  });

  it("uploads a script, and asks for what its marks need", async () => {
    const { api, user } = setup(NEW, {
      routes: {
        [`POST ${base}`]: () =>
          invalid({
            field: "script",
            index: 13,
            reason: "statement_not_allowed",
            detail: "ZestActionInvoke",
          }),
      },
    });
    await user.click(await screen.findByRole("radio", { name: "Recorded script" }));
    const content = '{"elementType":"ZestScript","statements":[{"value":"{{password}}"}]}';
    await user.upload(field("Script file"), new File([content], "admin-login.zst"));
    expect(await screen.findByText("admin-login.zst")).toBeTruthy();
    expect(screen.queryByLabelText("User name")).toBeNull();
    await user.type(field("Password"), "pw");
    await user.click(save());
    expect(await screen.findByText(/Statement 14, ZestActionInvoke, does more/)).toBeTruthy();
    expect(sent(api, "POST")[0]).toMatchObject({
      settings: { recorded_script: { file_name: "admin-login.zst" } },
      credentials: { script: content, password: "pw" },
    });
    const big = new File([new Uint8Array(1024 * 1024 + 1)], "big.zst");
    await user.upload(field("Script file"), big);
    expect(await screen.findByText("This file is too big: up to 1 MB.")).toBeTruthy();
  });

  it("refuses files that are too big without sending them", async () => {
    const { user } = setup(NEW);
    await user.click(await screen.findByRole("radio", { name: "Client certificate" }));
    const big = new File([new Uint8Array(100 * 1024 + 1)], "big.p12");
    await user.upload(field("Certificate file"), big);
    expect(await screen.findByText("This file is too big: up to 100 KB.")).toBeTruthy();
    expect(screen.queryByText("big.p12")).toBeNull();
  });

  it("uploads a certificate with its password", async () => {
    const { api, user } = setup(NEW, {
      t: target({ sign_in_hosts: [host("login.example.com")] }),
      routes: {
        [`POST ${base}`]: () =>
          invalid({ field: "certificate_password", reason: "wrong_password" }),
      },
    });
    await user.click(await screen.findByRole("radio", { name: "Client certificate" }));
    // The certificate is all there is: it is not an option.
    expect(screen.queryByRole("checkbox", { name: /asks for a client certificate/ })).toBeNull();
    await user.upload(
      field("Certificate file"),
      new File([new Uint8Array([48, 130, 255, 0])], "customer.p12"),
    );
    expect(await screen.findByText("4 B · not saved yet")).toBeTruthy();
    await user.type(field("Certificate password · if it has one"), "pw");
    await user.click(screen.getByRole("checkbox", { name: "login.example.com:443" }));
    await user.click(save());
    expect(await screen.findByText("The password does not open this file.")).toBeTruthy();
    expect(screen.getByText("4 B · not saved")).toBeTruthy();
    expect(sent(api, "POST")[0]).toMatchObject({
      settings: { certificate: { hosts: [START, { host: "login.example.com", port: 443 }] } },
      credentials: { certificate: { file: "MIL/AA==", password: "pw" } },
    });
  });

  it("shows the code of the seed being typed, without sending it", async () => {
    const { api, user } = setup(NEW);
    await user.click(await screen.findByRole("checkbox", { name: /asks for a one-time code/ }));
    await user.click(field("Seed"));
    await user.paste("JBSWY3DPEHPK3PXP");
    expect((await screen.findByTestId("current-code")).textContent).toMatch(/^\d{3} \d{3}$/);
    expect(screen.getByText("Advanced · only if the app says so")).toBeTruthy();
    await user.clear(field("Seed"));
    expect(screen.queryByTestId("current-code")).toBeNull();
    // An address has its own settings.
    await user.paste("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=8");
    expect((await screen.findByTestId("current-code")).textContent).toMatch(/^\d{4} \d{4}$/);
    expect(screen.queryByText("Advanced · only if the app says so")).toBeNull();
    expect(api.calls.every((c) => c.method === "GET")).toBe(true);
  });

  it("sends how to know that it is signed in", async () => {
    const { api, user } = setup(NEW);
    await user.click(await screen.findByRole("radio", { name: /only when signed out/ }));
    await user.type(field("Page to check"), "https://staging.example.com/");
    await user.type(field("Text"), "Sign in");
    await user.click(save());
    await waitFor(() => expect(sent(api, "POST")).toHaveLength(1));
    expect(sent(api, "POST")[0]).toMatchObject({
      settings: {
        check: { url: "https://staging.example.com/", text: "Sign in", shown: "signed_out" },
      },
    });
  });

  it("puts each error next to its field, and forgets it when it is corrected", async () => {
    const { user } = setup(NEW, {
      routes: {
        [`POST ${base}`]: () =>
          invalid(
            { field: "name", reason: "invalid" },
            { field: "login_url", reason: "required" },
            { field: "password", reason: "required" },
          ),
      },
    });
    await user.click(await screen.findByRole("button", { name: "Save" }));
    expect(await screen.findByText("Fix 3 fields before saving.")).toBeTruthy();
    expect(field("Password").getAttribute("aria-invalid")).toBe("true");
    expect(screen.getByText("Enter the password.")).toBeTruthy();
    await user.type(field("Password"), "x");
    expect(screen.queryByText("Enter the password.")).toBeNull();
    expect(screen.getByText("Fix 2 fields before saving.")).toBeTruthy();
  });

  it("says that the name is taken", async () => {
    const { user } = setup(NEW, {
      routes: { [`POST ${base}`]: () => ({ status: 409, body: { error: "name_taken" } }) },
    });
    await user.type(await screen.findByLabelText("Name"), "Admin");
    await user.click(save());
    expect(
      await screen.findByText("A test user named Admin already exists on this target."),
    ).toBeTruthy();
  });

  it("keeps what was written when the connection fails, but not the credentials", async () => {
    const { user } = setup(NEW, {
      routes: {
        [`POST ${base}`]: () => {
          throw new TypeError("network");
        },
      },
    });
    await user.type(await screen.findByLabelText("User name"), "ana");
    await user.type(field("Password"), "s3cret");
    await user.click(save());
    expect(await screen.findByText(/For safety, type the password again\./)).toBeTruthy();
    expect(field("Password").value).toBe("");
    expect(field("User name").value).toBe("ana");
  });

  it("offers to add the host of a login URL outside the target", async () => {
    let t = target({ authorisation_state: "authorised", authorisation: authorisation() });
    const { api, user } = setup(NEW, {
      routes: {
        [`GET ${targetPath}`]: () => ({ status: 200, body: t }),
        [`PUT ${targetPath}`]: () => {
          t = { ...t, version: 2, sign_in_hosts: [host("login.example.com")] };
          return { status: 200, body: t };
        },
      },
    });
    await user.type(await screen.findByLabelText("Login page URL"), "https://login.example.com/u");
    await user.type(field("Password"), "s3cret");
    expect(screen.getByText(/login.example.com:443 is not one of the target’s hosts/)).toBeTruthy();
    expect(screen.getByText(/This ends the target’s authorisation/)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Add sign-in host" }));
    await waitFor(() => expect(screen.queryByText(/is not one of the target’s hosts/)).toBeNull());
    expect(sent(api, "PUT")).toEqual([
      {
        name: "staging-shop",
        start_url: "https://staging.example.com/",
        hosts: [START, { host: "api.staging.example.com", port: 443 }],
        sign_in_hosts: [{ host: "login.example.com", port: 443 }],
        allowed_paths: [],
        excluded_paths: ["/logout"],
        max_requests_per_second: 10,
        accept_invalid_certificates: false,
        version: 1,
        end_authorisation: true,
      },
    ]);
    // What was being written stays.
    expect(field("Password").value).toBe("s3cret");
  });

  it("says why the host could not be added", async () => {
    const { user } = setup(NEW, {
      routes: {
        [`PUT ${targetPath}`]: () => ({
          status: 400,
          body: {
            error: "invalid_target",
            fields: [{ field: "sign_in_hosts", index: 0, reason: "address_not_allowed" }],
          },
        }),
      },
    });
    await user.type(await screen.findByLabelText("Login page URL"), "http://169.254.169.254/");
    // Nothing to end: the target is not authorised.
    expect(screen.queryByText(/This ends the target’s authorisation/)).toBeNull();
    await user.click(screen.getByRole("button", { name: "Add sign-in host" }));
    expect(await screen.findByText("169.254.169.254:80 can never be used.")).toBeTruthy();
  });

  it("sends who cannot manage the project back to the target", async () => {
    const { router } = setup(NEW, { p: project({ my_role: "analyst" }) });
    await waitFor(() => expect(router.state.location.pathname).toMatch(/b1$/));
  });
});

describe("Edit test user", () => {
  it("shows that the password is set, and keeps it", async () => {
    const { api, user } = setup(EDIT);
    expect(await screen.findByText("Password set")).toBeTruthy();
    expect(screen.getByText(/· 03 Dec 2026 by jdoe/)).toBeTruthy();
    expect(screen.queryByLabelText("Password")).toBeNull();
    const crumbs = screen.getByRole("navigation", { name: "Breadcrumb" });
    await waitFor(() =>
      expect(crumbs.textContent).toBe(
        "Projects / acme-webshop / Targets / staging-shop / Customer / Edit",
      ),
    );
    await user.clear(field("Name"));
    await user.type(field("Name"), "Buyer");
    await user.click(save());
    await waitFor(() => expect(sent(api, "PUT")).toHaveLength(1));
    expect(sent(api, "PUT")[0]).toEqual({
      version: 3,
      name: "Buyer",
      method: "login_page",
      settings: { username: "test-customer-01", login_page: { url: LOGIN } },
    });
  });

  it("replaces the password", async () => {
    const { api, user } = setup(EDIT);
    await user.click(await screen.findByRole("button", { name: "Replace password" }));
    expect(screen.getByText("Leave it empty to keep the saved one.")).toBeTruthy();
    await user.type(field("Password"), "new");
    await user.click(save());
    await waitFor(() => expect(sent(api, "PUT")).toHaveLength(1));
    expect(sent(api, "PUT")[0]).toMatchObject({ credentials: { password: "new" } });
  });

  it("asks for the password again when the address changes, and not when it goes back", async () => {
    const { user } = setup(EDIT);
    await user.type(await screen.findByLabelText("Login page URL"), "x");
    expect(
      screen.getByText(
        "You changed the login page URL. Type the password again: whisker never sends saved credentials to a new address.",
      ),
    ).toBeTruthy();
    expect(field("Password").value).toBe("");
    expect(screen.queryByText("Leave it empty to keep the saved one.")).toBeNull();
    await user.type(field("Login page URL"), "{Backspace}");
    expect(screen.getByText("Password set")).toBeTruthy();
    // What is typed is never hidden behind the saved one.
    await user.type(field("Login page URL"), "x");
    await user.type(field("Password"), "new");
    await user.type(field("Login page URL"), "{Backspace}");
    expect(field("Password").value).toBe("new");
    await user.clear(field("Password"));
    expect(screen.getByText("Password set")).toBeTruthy();
  });

  it("shows another test user when the URL changes to it", async () => {
    const other = testUser({ id: "7a1c2b1e-0000-4000-8000-0000000000e2", name: "Admin" });
    const { router } = setup(EDIT, {
      routes: { [`GET ${base}/${other.id}`]: () => ({ status: 200, body: other }) },
    });
    expect(await screen.findByRole("heading", { name: "Edit test user · Customer" })).toBeTruthy();
    await act(() =>
      router.navigate(`/projects/acme-webshop/targets/${TARGET_ID}/test-users/${other.id}/edit`),
    );
    expect(await screen.findByRole("heading", { name: "Edit test user · Admin" })).toBeTruthy();
    expect(field("Name").value).toBe("Admin");
  });

  it("asks for it again when the API does not accept to keep it", async () => {
    const { user } = setup(EDIT, {
      routes: { [`PUT ${one}`]: () => invalid({ field: "password", reason: "required_again" }) },
    });
    await user.click(await screen.findByRole("button", { name: "Save" }));
    expect(await screen.findByText("Enter the password again.")).toBeTruthy();
    expect(field("Password").getAttribute("aria-invalid")).toBe("true");
  });

  it("asks for all of them when they cannot be read", async () => {
    setup(EDIT, { users: [testUser({ credentials_readable: false })] });
    expect(await screen.findByText(/encryption key has changed/)).toBeTruthy();
    expect(field("Password")).toBeTruthy();
  });

  it("keeps the values of the tokens that do not change", async () => {
    const saved = testUser({
      method: "token",
      settings: {
        token: {
          items: [
            { kind: "header", name: "X-Api-Key" },
            { kind: "cookie", name: "sid" },
          ],
          hosts: [START],
        },
      },
      credentials: [credential("header", "x-api-key"), credential("cookie", "sid")],
    });
    const { api, user } = setup(EDIT, { users: [saved] });
    await waitFor(() => expect(screen.getAllByText("Value set")).toHaveLength(2));
    const second = screen.getAllByRole("button", { name: "Replace value" })[1];
    await user.click(second as HTMLElement);
    await user.type(field("Value 2"), "new");
    await user.click(save());
    await waitFor(() => expect(sent(api, "PUT")).toHaveLength(1));
    expect(sent(api, "PUT")[0]).toMatchObject({ credentials: { token_values: ["", "new"] } });
  });

  const certificate = (days: number) =>
    testUser({
      settings: {
        ...testUser().settings,
        certificate: {
          hosts: [START],
          subject: "CN=test-customer-01",
          issuer: "CN=Example Test CA",
          expires_at: new Date(Date.now() + days * 86_400_000 - 60_000).toISOString(),
        },
      },
      credentials: [credential("password"), credential("certificate")],
    });

  it.each([
    [400, null],
    [9, "Expires in 9 days"],
    [1, "Expires in 1 day"],
    [-3, "Expired"],
  ])("shows a certificate with %i days left", async (days, chip) => {
    setup(EDIT, { users: [certificate(days)] });
    expect(await screen.findByText("CN=test-customer-01")).toBeTruthy();
    if (chip) expect(screen.getByText(chip)).toBeTruthy();
    else expect(screen.queryByText(/Expire[sd] in|^Expired$/)).toBeNull();
  });

  it("removes the certificate, or asks for it again for a new host", async () => {
    const { api, user } = setup(EDIT, { users: [certificate(400)] });
    const other = await screen.findByRole("checkbox", { name: "api.staging.example.com:443" });
    await user.click(other);
    expect(screen.getByText(/You changed the hosts that receive the certificate/)).toBeTruthy();
    // The password does not go there.
    expect(screen.getByText("Password set")).toBeTruthy();
    await user.click(other);
    await user.click(screen.getByRole("button", { name: "Remove" }));
    await user.click(save());
    await waitFor(() => expect(sent(api, "PUT")).toHaveLength(1));
    expect(sent(api, "PUT")[0]).not.toHaveProperty("settings.certificate");
  });

  it("does not overwrite what someone else saved", async () => {
    let now = testUser();
    const { user } = setup(EDIT, {
      routes: {
        [`GET ${one}`]: () => ({ status: 200, body: now }),
        [`PUT ${one}`]: () => ({ status: 409, body: { error: "test_user_changed" } }),
      },
    });
    await user.type(await screen.findByLabelText("User name"), "-mine");
    now = testUser({ version: 4, settings: { ...now.settings, username: "theirs" } });
    await user.click(save());
    expect(await screen.findByText(/Someone else changed this test user/)).toBeTruthy();
    expect(field("User name").value).toBe("test-customer-01-mine");
    await user.click(screen.getByRole("button", { name: /load the current version/ }));
    await waitFor(() => expect(field("User name").value).toBe("theirs"));
  });

  it("says that it does not exist", async () => {
    setup(EDIT, {
      routes: { [`GET ${one}`]: () => ({ status: 404, body: { error: "not found" } }) },
    });
    expect(await screen.findByText("This test user does not exist.")).toBeTruthy();
    await act(async () => {});
  });
});
