import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { setSession } from "../../api/client.ts";
import { fakeApi } from "../../test/fakeApi.ts";
import { member, project, PROJECT_ID, regularUser, stubDialogs } from "../../test/projects.ts";
import { renderApp } from "../../test/render.tsx";
import { target, TARGET_ID } from "../../test/targets.ts";
import { credential, loginTest, TEST_USER_ID, testUser } from "../../test/testusers.ts";
import type { Project } from "../projects/format.ts";
import type { Target } from "../targets/format.ts";
import type { TestUser, TestUserSummary } from "../testusers/format.ts";
import type { LoginTest } from "./format.ts";

stubDialogs();

afterEach(() => {
  setSession(null);
  vi.unstubAllGlobals();
});

const targetPath = `/api/v1/projects/${PROJECT_ID}/targets/${TARGET_ID}`;
const one = `${targetPath}/test-users/${TEST_USER_ID}`;
const testPath = `${one}/login-test`;
const OPEN = `?login-test=${TEST_USER_ID}`;
const analyst = project({ my_role: "analyst" });

function setup({
  page = "",
  last = null as LoginTest | null,
  next = loginTest({ status: "running" }),
  t = target({ authorisation_state: "authorised" }),
  p = project(),
  user = testUser(),
  inUse,
  routes = {},
}: {
  page?: string;
  last?: LoginTest | null;
  /** What starting a test returns. */
  next?: LoginTest;
  t?: Target;
  p?: Project;
  user?: TestUser;
  inUse?: TestUserSummary["in_use_by"];
  routes?: Parameters<typeof fakeApi>[0];
} = {}) {
  let test = last;
  const summary = () => ({
    ...user,
    ...(inUse && { in_use_by: inUse }),
    ...(test && {
      last_login_test: {
        status: test.status,
        by: test.started_by,
        at: test.finished_at ?? test.created_at,
      },
    }),
  });
  const api = fakeApi({
    "GET /api/v1/auth/me": () => ({ status: 200, body: regularUser }),
    "GET /api/v1/projects": () => ({ status: 200, body: { projects: [p] } }),
    [`GET /api/v1/projects/${PROJECT_ID}/members`]: () => ({
      status: 200,
      body: { members: [member("jdoe", "Jane Doe", "manager")] },
    }),
    [`GET ${targetPath}`]: () => ({ status: 200, body: t }),
    [`PUT ${targetPath}`]: () => {
      test = null;
      return { status: 200, body: t };
    },
    [`GET ${targetPath}/authorisations`]: () => ({ status: 200, body: { authorisations: [] } }),
    [`GET ${targetPath}/test-users`]: () => ({ status: 200, body: { test_users: [summary()] } }),
    [`GET ${one}`]: () => ({ status: 200, body: user }),
    [`PUT ${one}`]: () => ({ status: 200, body: user }),
    [`GET ${testPath}`]: () => (test ? { status: 200, body: test } : { status: 404 }),
    [`POST ${testPath}`]: () => {
      test = next;
      return { status: 201, body: test };
    },
    [`DELETE ${testPath}`]: () => {
      test = null;
      return { status: 204 };
    },
    ...routes,
  });
  const app = renderApp(`/projects/${p.name}/targets/${TARGET_ID}${page}`);
  const count = (method: string, path = testPath) =>
    api.calls.filter((c) => c.method === method && c.path === path).length;
  return { api, count, ...app, user: userEvent.setup() };
}

const dialog = () => screen.findByRole("dialog", { name: "Login test · Customer" });
const panel = async () => within(await dialog());
const testLogin = () => screen.findByRole("button", { name: "Test login as Customer" });

describe("Login test", () => {
  it("starts from the target's page, shows its steps, and is cancelled", async () => {
    const steps: LoginTest["steps"] = [
      { step: "open_page", state: "done", milliseconds: 1200 },
      { step: "password", state: "running" },
      { step: "check_session", state: "pending" },
    ];
    const running = loginTest({
      status: "running",
      started_at: new Date(Date.now() - 42_000).toISOString(),
      steps,
    });
    delete running.finished_at;
    const { user, count } = setup({ next: running });
    await user.click(await testLogin());
    const p = await panel();
    expect(await p.findByText("Testing…")).toBeTruthy();
    expect(p.getByText("staging-shop · Login page")).toBeTruthy();
    expect(p.getByText(/^0:4\d · stops at 3:00$/)).toBeTruthy();
    expect(p.getByText("Open the page").textContent).toBe("Open the page · Done");
    expect(p.getByText("1.2 s")).toBeTruthy();
    expect(p.getByText("Type the password").textContent).toBe("Type the password · Running");
    await user.click(p.getByRole("button", { name: "Cancel test" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(await screen.findByText("Not tested")).toBeTruthy();
    expect([count("POST"), count("DELETE")]).toEqual([1, 1]);
  });

  it("shows the result when it ended just before it was cancelled", async () => {
    let test = loginTest({ status: "running", started_at: new Date().toISOString() });
    const { user } = setup({
      page: OPEN,
      last: test,
      routes: {
        [`GET ${testPath}`]: () => ({ status: 200, body: test }),
        [`DELETE ${testPath}`]: () => {
          test = loginTest({ status: "passed" });
          return { status: 409, body: { error: "login_test_finished" } };
        },
      },
    });
    const p = await panel();
    await user.click(await p.findByRole("button", { name: "Cancel test" }));
    expect(await p.findByText("Login test passed")).toBeTruthy();
  });

  it("does not close what was opened while it was being cancelled", async () => {
    let answer = () => {};
    const { user, router, count } = setup({
      page: OPEN,
      last: loginTest({ status: "running", started_at: new Date().toISOString() }),
      routes: {
        [`DELETE ${testPath}`]: () =>
          new Promise((done) => {
            answer = () => done({ status: 204 });
          }),
      },
    });
    const p = await panel();
    await user.click(await p.findByRole("button", { name: "Cancel test" }));
    await user.click(p.getByRole("button", { name: "Close panel" }));
    await router.navigate(`/projects/${project().name}/targets/${TARGET_ID}${OPEN}`);
    await dialog();
    const before = count("GET");
    answer();
    await waitFor(() => expect(count("GET")).toBeGreaterThan(before));
    expect(router.state.location.search).toBe(OPEN);
  });

  it("does not show the last result while it reads the new one", async () => {
    let gets = 0;
    const { user } = setup({
      page: OPEN,
      last: refused,
      routes: {
        [`GET ${testPath}`]: () =>
          ++gets === 1 ? { status: 200, body: refused } : new Promise(() => {}),
      },
    });
    const p = await panel();
    expect(await p.findByRole("alert")).toBeTruthy();
    await user.click(p.getByRole("button", { name: "Close panel" }));
    await user.click(await testLogin());
    const now = await panel();
    expect(now.getByRole("status", { name: "Loading the login test" })).toBeTruthy();
    expect(now.queryByRole("alert")).toBeNull();
  });

  it("opens the one that waits instead of starting another", async () => {
    const queued = loginTest({ status: "queued", ahead: 2 });
    const { user, count } = setup({ last: queued });
    await user.click(await testLogin());
    const p = await panel();
    expect(await p.findByText(/Another login test is running/)).toBeTruthy();
    expect(p.getByText("2 ahead · tests take up to 3 minutes")).toBeTruthy();
    expect(count("POST")).toBe(0);
  });

  it("says what proves that it signed in", async () => {
    const passed = loginTest({
      proof: {
        url: "https://staging.example.com/account",
        shows: "Sign out",
        sign_in_form: false,
        with: { status: 200 },
        without: { status: 302, location: "https://staging.example.com/login" },
        cookies: ["session"],
        headers: [],
      },
      needed_requests: [{ method: "POST", url: "https://staging.example.com/login" }],
    });
    const { user, router, count } = setup({ last: passed });
    // The last result, without signing in again.
    await user.click(await screen.findByRole("button", { name: /login test of Customer$/ }));
    expect(router.state.location.search).toBe(OPEN);
    const p = await panel();
    expect((await p.findByRole("status")).textContent).toBe(
      "Signed in. After signing in, /account shows “Sign out” and there is a new cookie, session. Before, it redirected to /login.",
    );
    expect(p.getByText("18 s")).toBeTruthy();
    expect(p.getByText("Requests that signing in needed · 1")).toBeTruthy();
    expect(count("POST")).toBe(0);
    await user.click(p.getByRole("button", { name: "Close" }));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(router.state.location.search).toBe("");
  });

  const refused = loginTest({
    status: "failed",
    reason: "credentials_refused",
    detail: "Invalid email or password",
    url: "https://staging.example.com/login",
    has_picture: true,
    steps: [
      { step: "open_page", state: "done", milliseconds: 1200 },
      { step: "check_session", state: "failed" },
    ],
  });

  it("leads a Manager to where it is fixed", async () => {
    const { user, router } = setup({ page: OPEN, last: refused });
    const p = await panel();
    expect((await p.findByRole("alert")).textContent).toBe(
      "Credentials refused at step “Check the session”. The page answered “Invalid email or password”.",
    );
    const picture = p.getByRole<HTMLImageElement>("img", { name: /last page/ });
    expect(picture.getAttribute("src")).toBe(`${testPath}/picture?test=${refused.id}`);
    expect(p.queryByText(/Only Managers/)).toBeNull();
    await user.click(p.getByRole("button", { name: "Replace credentials" }));
    expect(router.state.location.pathname).toMatch(/\/edit$/);
    // Ready to be typed, instead of "Password set".
    expect(await screen.findByLabelText("Password")).toBeTruthy();
    expect(screen.queryByText("Password set")).toBeNull();
  });

  it("cannot be repeated while a scan uses the test user", async () => {
    setup({
      page: OPEN,
      last: refused,
      inUse: { id: "s26", number: 26, status: "queued" },
    });
    const panel = within(await screen.findByRole("dialog"));
    for (const name of ["Test again", "Replace credentials"])
      expect((await panel.findByRole<HTMLButtonElement>("button", { name })).disabled).toBe(true);
    expect(panel.getByText(/^A scan is using this test user/)).toBeTruthy();
  });

  it("tells an Analyst who can fix it", async () => {
    setup({ page: OPEN, last: refused, p: analyst });
    const p = await panel();
    expect(
      await p.findByText(/Only Managers of this project, such as Jane Doe, can change/),
    ).toBeTruthy();
    expect(p.getByRole("button", { name: "Test again" })).toBeTruthy();
    expect(p.queryByRole("button", { name: "Replace credentials" })).toBeNull();
  });

  it("opens the check when it could not be confirmed", async () => {
    const last = loginTest({ status: "not_confirmed", reason: "nothing_changes" });
    const { user } = setup({ page: OPEN, last });
    const p = await panel();
    await user.click(await p.findByRole("button", { name: "Set how to know it is signed in" }));
    expect(await screen.findByLabelText("Page to check")).toBeTruthy();
  });

  it("opens the certificate of a test user that has none", async () => {
    const last = loginTest({ status: "failed", reason: "certificate_refused" });
    const { user } = setup({ page: OPEN, last });
    const p = await panel();
    await user.click(await p.findByRole("button", { name: "Edit certificate" }));
    const toggle = await screen.findByRole<HTMLInputElement>("checkbox", { name: /certificate/i });
    expect(toggle.checked).toBe(true);
  });

  it("adds the host that was blocked", async () => {
    const last = loginTest({
      status: "failed",
      reason: "host_out_of_scope",
      host: { host: "login.example.com", port: 443 },
    });
    const { api, user } = setup({ page: OPEN, last });
    const p = await panel();
    await user.click(await p.findByRole("button", { name: "Add as sign-in host" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(api.calls.find((c) => c.method === "PUT")?.body).toMatchObject({
      sign_in_hosts: [{ host: "login.example.com", port: 443 }],
      end_authorisation: true,
    });
  });

  it("does not start without authorisation, and says why", async () => {
    setup({ t: target() });
    expect(((await testLogin()) as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText(/^Test login needs the authorisation/)).toBeTruthy();
  });

  it("does not start with credentials that cannot be read", async () => {
    setup({ user: testUser({ credentials_readable: false }) });
    expect(((await testLogin()) as HTMLButtonElement).disabled).toBe(true);
  });

  it("says why the API did not start it", async () => {
    const { user } = setup({
      routes: {
        [`POST ${testPath}`]: () => ({ status: 409, body: { error: "certificate_expired" } }),
      },
    });
    await user.click(await testLogin());
    expect(await screen.findByText(/client certificate has expired/)).toBeTruthy();
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it.each([
    ["a Viewer", project({ my_role: "viewer" }), false],
    ["an archived project", project({ archived_at: "2026-12-04T10:00:00Z" }), true],
  ])("cannot be started by %s", async (_, p, opens) => {
    const { count } = setup({ page: OPEN, last: refused, p });
    expect((await screen.findAllByText("Login test failed")).length).toBeGreaterThan(0);
    expect(screen.queryByRole("button", { name: /Test login|Test again/ })).toBeNull();
    expect(Boolean(screen.queryByRole("dialog"))).toBe(opens);
    if (!opens) expect(count("GET")).toBe(0);
  });

  it("starts after saving the test user", async () => {
    const { api, user, router } = setup({ page: `/test-users/${TEST_USER_ID}/edit` });
    await user.click(await screen.findByRole("button", { name: "Save and test login" }));
    expect(await (await panel()).findByText("Testing…")).toBeTruthy();
    expect(router.state.location.search).toBe(OPEN);
    expect(api.calls.filter((c) => c.method !== "GET").map((c) => c.method)).toEqual([
      "PUT",
      "POST",
    ]);
  });

  it("says on the target's page that it was saved but not tested", async () => {
    const { user } = setup({
      page: `/test-users/${TEST_USER_ID}/edit`,
      routes: {
        [`POST ${testPath}`]: () => ({ status: 409, body: { error: "address_not_approved" } }),
      },
    });
    await user.click(await screen.findByRole("button", { name: "Save and test login" }));
    expect(await screen.findByText(/private address that is not approved/)).toBeTruthy();
    expect(await testLogin()).toBeTruthy();
  });

  it("cannot test what is saved without authorisation", async () => {
    const { user, count } = setup({
      page: `/test-users/${TEST_USER_ID}/edit`,
      t: target(),
      user: testUser({ credentials: [credential("password")] }),
    });
    const both = await screen.findByRole<HTMLButtonElement>("button", {
      name: "Save and test login",
    });
    expect(both.disabled).toBe(true);
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await testLogin()).toBeTruthy();
    expect(count("POST")).toBe(0);
  });
});
