import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { setSession } from "../api/client.ts";
import type { Project } from "../features/projects/format.ts";
import type { CodeUpload } from "../features/scans/format.ts";
import type { Target } from "../features/targets/format.ts";
import type { TestUserSummary } from "../features/testusers/format.ts";
import { adminUser, fakeApi } from "../test/fakeApi.ts";
import { project, PROJECT_ID, regularUser, stubDialogs } from "../test/projects.ts";
import { renderApp } from "../test/render.tsx";
import {
  FakeXHR,
  grayScan,
  projectCode,
  scan,
  SCAN_ID,
  targetScan,
  TOOL_LIST,
  upload,
  UPLOAD_ID,
  whiteScan,
} from "../test/scans.ts";
import { authorisation, host, privateHost, target, TARGET_ID } from "../test/targets.ts";
import { loginTest, TEST_USER_ID, testUserSummary } from "../test/testusers.ts";

stubDialogs();

beforeEach(() => {
  FakeXHR.install();
  setSession(regularUser.csrf_token);
});

afterEach(() => {
  setSession(null);
  vi.unstubAllGlobals();
});

const base = `/api/v1/projects/${PROJECT_ID}`;

function setup(
  p: Project,
  { stored = upload(), me = regularUser, extra = {}, search = "" } = {} as {
    search?: string;
    stored?: CodeUpload;
    me?: typeof adminUser;
    extra?: Parameters<typeof fakeApi>[0];
  },
) {
  const api = fakeApi({
    "GET /api/v1/auth/me": () => ({ status: 200, body: me }),
    "GET /api/v1/projects": (req) => {
      const name = new URL(req.url).searchParams.get("name");
      return { status: 200, body: { projects: name === p.name ? [p] : [] } };
    },
    "GET /api/v1/scan-tools": () => ({ status: 200, body: { tools: TOOL_LIST } }),
    [`GET ${base}/code`]: () => ({ status: 200, body: projectCode() }),
    [`GET ${base}/uploads/${UPLOAD_ID}`]: () => ({ status: 200, body: stored }),
    [`GET ${base}/scans/${SCAN_ID}`]: () => ({ status: 200, body: scan({ status: "queued" }) }),
    ...extra,
  });
  const app = renderApp(`/projects/${p.name}/scans/new${search}`);
  return { api, ...app, user: userEvent.setup() };
}

function archive(name = "acme-webshop-src.zip", size = 300 << 20): File {
  const f = new File(["PK"], name, { type: "application/zip" });
  Object.defineProperty(f, "size", { value: size });
  return f;
}

async function choose(file: File) {
  const input = await screen.findByLabelText("Source archive");
  fireEvent.change(input, { target: { files: [file] } });
}

const launchButton = () => screen.getByRole("button", { name: "Launch scan" }) as HTMLButtonElement;

describe("ScanNewPage", () => {
  it("shows the 0.1 frame: drop zone with the server's limit, tools and launch bar", async () => {
    setup(project({ my_role: "analyst" }));
    expect(await screen.findByText("Drop a source archive here")).toBeTruthy();
    expect(await screen.findByText(".zip, .tar.gz or .tgz · up to 500 MB")).toBeTruthy();
    expect(screen.getByRole("navigation", { name: "Breadcrumb" }).textContent).toBe(
      "Projects / acme-webshop / New scan",
    );
    // No tabs and no header buttons on New scan (design: 0.1 frame).
    expect(screen.queryByRole("navigation", { name: "Project sections" })).toBeNull();
    expect(screen.queryByRole("button", { name: "New scan" })).toBeNull();
    for (const name of [
      /^Opengrep · code analysis\s*rules for Express, and generic ones for JavaScript\/TypeScript, Python, Java, PHP and Go$/,
      /^Trivy · dependencies\s*offline database, updated 19 Dec 2026$/,
      /^Trivy · secrets\s*stored redacted, the full value is never kept$/,
    ]) {
      const tool = await screen.findByRole("checkbox", { name });
      expect((tool as HTMLInputElement).checked).toBe(true);
    }
    expect(screen.getByText("SAST · 3 tools")).toBeTruthy();
    expect(launchButton().disabled).toBe(true);
    expect(screen.getByText("Archives are extracted safely and never executed.")).toBeTruthy();
  });

  it("uploads with progress and the CSRF token, then launches once ready", async () => {
    const { user, api, router } = setup(project(), {
      extra: {
        [`POST ${base}/scans`]: () => ({ status: 201, body: scan({ status: "queued" }) }),
      },
    });
    await screen.findByText(".zip, .tar.gz or .tgz · up to 500 MB");
    await choose(archive());
    const xhr = FakeXHR.last();
    expect(xhr.method).toBe("POST");
    expect(xhr.url).toBe(`${base}/uploads?filename=acme-webshop-src.zip`);
    expect(xhr.headers["Content-Type"]).toBe("application/octet-stream");
    expect(xhr.headers["X-CSRF-Token"]).toBe(regularUser.csrf_token);

    xhr.progress(186 << 20, 300 << 20);
    expect(await screen.findByText("Uploading · 186 MB of 300 MB · 62%")).toBeTruthy();
    expect(
      screen.getByRole("progressbar", { name: "Upload progress" }).getAttribute("aria-valuenow"),
    ).toBe("62");

    xhr.respond(201, upload({ status: "uploaded", extracted: undefined }));
    expect(await screen.findByText("300 MB · 4,218 files · 312 MB extracted")).toBeTruthy();
    expect(screen.getByText("Ready")).toBeTruthy();
    expect(screen.getByText("SAST · 3 tools · acme-webshop-src.zip")).toBeTruthy();

    await user.click(launchButton());
    await waitFor(() =>
      expect(router.state.location.pathname).toBe(`/projects/acme-webshop/scans/${SCAN_ID}`),
    );
    const post = api.calls.find((c) => c.method === "POST" && c.path === `${base}/scans`);
    expect(post?.body).toEqual({
      mode: "sast",
      upload_id: UPLOAD_ID,
      tools: ["opengrep", "trivy-sca", "trivy-secrets"],
    });
  });

  it("runs only the tools left checked", async () => {
    const { user, api } = setup(project(), {
      extra: { [`POST ${base}/scans`]: () => ({ status: 201, body: scan() }) },
    });
    await screen.findByText(".zip, .tar.gz or .tgz · up to 500 MB");
    await choose(archive());
    FakeXHR.last().respond(201, upload());
    await screen.findByText("SAST · 3 tools · acme-webshop-src.zip");
    const box = (name: RegExp) => screen.getByRole("checkbox", { name });
    await user.click(box(/Opengrep/));
    await user.click(box(/Trivy · dependencies/));
    await user.click(box(/Trivy · secrets/));
    expect(launchButton().disabled).toBe(true);
    await user.click(box(/Trivy · dependencies/));
    expect(screen.getByText("SAST · 1 tool · acme-webshop-src.zip")).toBeTruthy();
    await user.click(launchButton());
    await waitFor(() =>
      expect(api.calls.find((c) => c.method === "POST")?.body).toMatchObject({
        tools: ["trivy-sca"],
      }),
    );
  });

  it("leaves out the dependency scan until its database is there", async () => {
    let tools: typeof TOOL_LIST = TOOL_LIST.map((t) =>
      t.tool === "trivy-sca"
        ? { tool: t.tool, mode: t.mode, available: false, reason: "database_missing" as const }
        : t,
    );
    const { user } = setup(project(), {
      extra: {
        "GET /api/v1/scan-tools": () => ({ status: 200, body: { tools } }),
        [`POST ${base}/scans`]: () => ({ status: 409, body: { error: "tool_unavailable" } }),
      },
    });
    const sca = (await screen.findByRole("checkbox", {
      name: /^Trivy · dependencies\s*offline database, not downloaded yet$/,
    })) as HTMLInputElement;
    expect([sca.disabled, sca.checked]).toEqual([true, false]);
    expect(screen.getByText("SAST · 2 tools")).toBeTruthy();
    // A refused launch asks for the tools again: they changed.
    await screen.findByText(".zip, .tar.gz or .tgz · up to 500 MB");
    await choose(archive());
    FakeXHR.last().respond(201, upload());
    await screen.findByText("SAST · 2 tools · acme-webshop-src.zip");
    tools = TOOL_LIST;
    await user.click(launchButton());
    expect(await screen.findByText("SAST · 3 tools · acme-webshop-src.zip")).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toBe(
      "A selected tool is not available on this server.",
    );
  });

  it("says when the tools cannot be loaded", async () => {
    setup(project(), { extra: { "GET /api/v1/scan-tools": () => ({ status: 500 }) } });
    expect(
      await screen.findByText("The tools could not be loaded. Reload the page to try again."),
    ).toBeTruthy();
    expect(launchButton().disabled).toBe(true);
  });

  it("allows launching while the archive is still extracting", async () => {
    setup(project(), { stored: upload({ status: "extracting", extracted: undefined }) });
    await screen.findByText(".zip, .tar.gz or .tgz · up to 500 MB");
    await choose(archive());
    FakeXHR.last().respond(201, upload({ status: "uploaded" }));
    expect(await screen.findByText("Extracting safely…")).toBeTruthy();
    expect(screen.getByText("300 MB · uploaded")).toBeTruthy();
    expect(
      screen.getByText("You can launch the scan now. It waits until extraction finishes."),
    ).toBeTruthy();
    expect(
      screen.getByText("SAST · 3 tools · acme-webshop-src.zip (still extracting, the scan waits)"),
    ).toBeTruthy();
    expect(launchButton().disabled).toBe(false);
  });

  it("shows a rejected archive with its reason and blocks launch", async () => {
    setup(project(), {
      stored: upload({ status: "rejected", reject_reason: "unsafe_paths", extracted: undefined }),
    });
    await screen.findByText(".zip, .tar.gz or .tgz · up to 500 MB");
    await choose(archive("vendor-dump.zip", 212 << 20));
    FakeXHR.last().respond(201, upload({ status: "uploaded", file_name: "vendor-dump.zip" }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe(
      "Rejected: Unsafe paths. The archive contains entries that point outside its folder (for example ../../etc). Nothing was extracted.",
    );
    expect(screen.getByRole("button", { name: "Choose another file" })).toBeTruthy();
    expect(launchButton().disabled).toBe(true);
  });

  it("refuses a file over the limit without sending it", async () => {
    setup(project());
    await screen.findByText(".zip, .tar.gz or .tgz · up to 500 MB");
    await choose(archive("acme-full-history.zip", 734 << 20));
    expect(await screen.findByText("734 MB · not sent")).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toBe(
      "This file is over 500 MB. It was not uploaded. Remove build output or dependency folders and try again.",
    );
    expect(FakeXHR.all).toHaveLength(0);
  });

  it("keeps the file after a network error so Retry can resend it", async () => {
    const { user } = setup(project());
    await screen.findByText(".zip, .tar.gz or .tgz · up to 500 MB");
    await choose(archive());
    const first = FakeXHR.last();
    first.progress(123 << 20, 300 << 20);
    first.fail();
    expect(await screen.findByText("Upload stopped at 41%")).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toBe(
      "The upload was interrupted. Check your connection and try again.",
    );
    await user.click(screen.getByRole("button", { name: "Retry upload" }));
    expect(FakeXHR.all).toHaveLength(2);
    expect(FakeXHR.last().url).toBe(first.url);
  });

  it("explains a file the server refuses as not an archive", async () => {
    setup(project());
    await screen.findByText(".zip, .tar.gz or .tgz · up to 500 MB");
    await choose(archive("notes.zip", 2048));
    FakeXHR.last().respond(400, { error: "unsupported_archive" });
    expect(await screen.findByText("2 KB · not uploaded")).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toBe(
      "This file is not a zip or tar.gz archive. It was not uploaded. Choose a .zip, .tar.gz or .tgz file.",
    );
  });

  it("goes back to the drop zone when the upload is cancelled", async () => {
    const { user } = setup(project());
    await screen.findByText(".zip, .tar.gz or .tgz · up to 500 MB");
    await choose(archive());
    FakeXHR.last().progress(1 << 20, 300 << 20);
    await user.click(await screen.findByRole("button", { name: "Cancel upload" }));
    expect(await screen.findByText("Drop a source archive here")).toBeTruthy();
  });

  it("shows launch errors above the launch bar", async () => {
    const { user } = setup(project(), {
      extra: { [`POST ${base}/scans`]: () => ({ status: 409, body: { error: "upload_used" } }) },
    });
    await screen.findByText(".zip, .tar.gz or .tgz · up to 500 MB");
    await choose(archive());
    FakeXHR.last().respond(201, upload());
    await screen.findByText("Ready");
    await user.click(launchButton());
    expect(
      await screen.findByText(
        "This upload is already used by another scan. Upload the code again for a new scan.",
      ),
    ).toBeTruthy();
  });

  it("needs at least one tool", async () => {
    const { user } = setup(project());
    await screen.findByText(".zip, .tar.gz or .tgz · up to 500 MB");
    await choose(archive());
    FakeXHR.last().respond(201, upload());
    await screen.findByText("Ready");
    for (const tool of await screen.findAllByRole("checkbox")) await user.click(tool);
    expect(screen.getByText("SAST · 0 tools · acme-webshop-src.zip")).toBeTruthy();
    expect(launchButton().disabled).toBe(true);
  });

  it("is not available to Viewers or on archived projects", async () => {
    setup(project({ my_role: "viewer" }));
    expect(
      await screen.findByText(
        "Your role in this project does not allow launching scans. A Manager or Analyst can.",
      ),
    ).toBeTruthy();
    expect(screen.queryByText("Drop a source archive here")).toBeNull();
  });

  it("tells archived projects to restore first", async () => {
    setup(project({ archived_at: "2026-12-20T10:00:00Z" }));
    const notice = await screen.findByText("This project is archived. Restore it to launch scans.");
    expect(
      within(notice.closest("[role=alert]") as HTMLElement).getByText(/archived/),
    ).toBeTruthy();
    expect(screen.queryByText("Drop a source archive here")).toBeNull();
  });
});

describe("New black box scan", () => {
  const authorised = { authorisation_state: "authorised", authorisation: authorisation() } as const;
  const analyst = project({ my_role: "analyst" });
  function open(p: Project, targets: Target[], search = "", extra = {}) {
    const view = setup(p, {
      search,
      extra: {
        [`GET ${base}/targets`]: () => ({ status: 200, body: { targets } }),
        [`POST ${base}/scans`]: () => ({
          status: 201,
          body: targetScan({ status: "queued", jobs: [] }),
        }),
        ...extra,
      },
    });
    return {
      ...view,
      launches: () =>
        view.api.calls.filter((c) => c.method === "POST" && c.path === `${base}/scans`),
    };
  }
  const radio = (name: string) => screen.getByRole("radio", { name }) as HTMLInputElement;
  const select = () => screen.getByRole("combobox", { name: "Target" });
  const box = () => screen.getByRole("checkbox") as HTMLInputElement;

  it("launches a passive scan of the only target, by default", async () => {
    const { user, router, launches } = open(analyst, [target(authorised)]);
    expect(await screen.findByText("Drop a source archive here")).toBeTruthy();
    expect(radio("SAST only").checked).toBe(true);
    await user.click(radio("Black box"));
    expect(await screen.findByText("Black box · Passive · staging.example.com")).toBeTruthy();
    expect(screen.queryByText("Drop a source archive here")).toBeNull();
    expect(radio("Passive").checked).toBe(true);
    expect(screen.getByText(/^Crawl and passive scan · set by the intensity/)).toBeTruthy();
    expect(screen.getByText("Scope:").parentElement?.textContent).toBe(
      "Scope: staging.example.com:443, api.staging.example.com:443 · every path",
    );
    expect(screen.getByText("Off limits:").parentElement?.textContent).toBe("Off limits: /logout");
    expect(
      screen.getByText(
        "Authorised by jdoe on 03 Dec 2026 · scope: 1 host · 1 excluded path · reference Contract ACME-2027-014.",
      ),
    ).toBeTruthy();
    await user.click(launchButton());
    await waitFor(() =>
      expect(router.state.location.pathname).toBe(`/projects/acme-webshop/scans/${SCAN_ID}`),
    );
    expect(launches().map((c) => c.body)).toEqual([
      {
        mode: "black_box",
        target_id: TARGET_ID,
        target_version: 1,
        intensity: "passive",
        tools: ["zap"],
      },
    ]);
  });

  it("asks to confirm a full scan, again after any change", async () => {
    const other = target({ ...authorised, id: "b2", name: "partner-api" });
    const { user, launches } = open(analyst, [target(authorised), other], `?target=${TARGET_ID}`);
    await screen.findByText("Black box · Passive · staging.example.com");
    expect(launchButton().disabled).toBe(false);
    await user.click(radio("Full"));
    expect(screen.getByRole("alert").textContent).toContain("Full sends real attacks.");
    const waiting = "Black box · Full · staging.example.com · check the box above to launch";
    expect(screen.getByText(waiting)).toBeTruthy();
    expect(launchButton().disabled).toBe(true);
    await user.click(box());
    expect(launchButton().disabled).toBe(false);

    await user.selectOptions(select(), "b2");
    expect(box().checked).toBe(false);
    await user.selectOptions(select(), TARGET_ID);
    expect(box().checked).toBe(false);
    await user.click(box());
    await user.click(radio("Passive"));
    expect(screen.queryByRole("checkbox")).toBeNull();
    await user.click(radio("Full"));
    expect(box().checked).toBe(false);
    expect(launchButton().disabled).toBe(true);
    await user.click(box());
    await user.click(launchButton());
    await waitFor(() => expect(launches()).toHaveLength(1));
    expect(launches()[0]?.body).toMatchObject({ intensity: "full", accept_data_changes: true });
  });

  it.each([
    ["a Manager", project(), "Add one in Targets.", true],
    ["an Analyst", analyst, "A Manager of this project adds them in Targets.", false],
  ])("without targets, says who adds them: %s", async (_, p, text, link) => {
    const { user } = open(p, []);
    await user.click(await screen.findByRole("radio", { name: "Black box" }));
    const title = await screen.findByText("No targets yet");
    expect(title.parentElement?.textContent).toContain(text);
    expect(screen.queryByRole("link", { name: "Targets" }) !== null).toBe(link);
    expect(screen.getByText("Black box · Passive · no target")).toBeTruthy();
    expect(launchButton().disabled).toBe(true);
  });

  const portal = "portal.internal.example.com:8080";
  it.each<[string, Partial<Target>, RegExp, RegExp]>([
    [
      "no authorisation",
      {},
      /^Authorisation not recorded. Record that testing this scope is authorised/,
      /^Authorisation not recorded. A Manager of this project must record it before/,
    ],
    [
      "a wider scope",
      { ...authorised, authorisation_state: "scope_changed" },
      /^The scope changed after the authorisation. Record it again for the current scope/,
      /^The scope changed after the authorisation. A Manager of this project must record it again/,
    ],
    [
      "an address that waits",
      { ...authorised, hosts: [privateHost("pending")] },
      new RegExp(`^Waiting for an admin. ${portal} resolves to a private address`),
      new RegExp(`^Waiting for an admin. ${portal} resolves to a private address`),
    ],
    [
      "a refused address",
      { ...authorised, hosts: [privateHost("refused", "Production")] },
      /An admin refused the private address of .* Reason: “Production”/,
      /An admin refused the private address of/,
    ],
    [
      "a revoked address",
      { ...authorised, hosts: [privateHost("revoked")] },
      /An admin revoked the approval of/,
      /An admin revoked the approval of/,
    ],
    [
      "hosts that were never checked",
      { ...authorised, hosts: [host("a.example", 443, { status: "unchecked" })] },
      /have not been checked/,
      /have not been checked/,
    ],
  ])("does not launch with %s, and says who can fix it", async (_, overrides, manager, other) => {
    for (const [p, text] of [
      [project(), manager],
      [analyst, other],
    ] as const) {
      const view = open(p, [target(overrides)], `?target=${TARGET_ID}`);
      await screen.findByRole("combobox", { name: "Target" });
      const notices = [...screen.queryAllByRole("status"), ...screen.queryAllByRole("alert")].map(
        (n) => n.textContent,
      );
      expect(notices.some((n) => text.test(n))).toBe(true);
      expect(launchButton().disabled).toBe(true);
      if (p === analyst) {
        expect(screen.queryByRole("button", { name: /Record authorisation|Ask again/ })).toBeNull();
      }
      view.unmount();
    }
  });

  it("records the authorisation and then launches", async () => {
    let now = target();
    const { user } = open(project(), [], `?target=${TARGET_ID}`, {
      [`GET ${base}/targets`]: () => ({ status: 200, body: { targets: [now] } }),
      [`POST ${base}/targets/${TARGET_ID}/authorisations`]: () => {
        now = target(authorised);
        return { status: 201, body: authorisation() };
      },
    });
    await user.click(await screen.findByRole("button", { name: "Record authorisation" }));
    const dialog = within(screen.getByRole("dialog"));
    await user.click(dialog.getByRole("checkbox"));
    await user.click(dialog.getByRole("button", { name: "Record authorisation" }));
    expect(await screen.findByText(/^Authorised by jdoe/)).toBeTruthy();
    expect(launchButton().disabled).toBe(false);
  });

  it("keeps the target it shows when the list changes", async () => {
    let list = [target(authorised)];
    const { user } = open(analyst, [], "", {
      [`GET ${base}/targets`]: () => ({ status: 200, body: { targets: list } }),
      [`POST ${base}/scans`]: () => ({ status: 409, body: { error: "target_changed" } }),
    });
    await user.click(await screen.findByRole("radio", { name: "Black box" }));
    await user.click(await screen.findByRole("radio", { name: "Full" }));
    await user.click(box());
    const billing = target({ ...authorised, id: "b2", name: "billing" });
    list = [billing, target({ ...authorised, version: 2 })];
    await user.click(launchButton());
    expect(await screen.findByRole("option", { name: /^billing/ })).toBeTruthy();
    expect((select() as HTMLSelectElement).value).toBe(TARGET_ID);
    // It was edited: what was confirmed is not what it is now.
    expect(box().checked).toBe(false);
    list = [billing];
    await user.click(box());
    await user.click(launchButton());
    expect(await screen.findByText(/no longer exists. Choose another one/)).toBeTruthy();
    expect(launchButton().disabled).toBe(true);
  });

  it("does not choose another target when the one of the link is gone", async () => {
    const { user } = open(analyst, [target(authorised)], "?target=gone");
    expect(await screen.findByText(/no longer exists. Choose another one/)).toBeTruthy();
    expect(launchButton().disabled).toBe(true);
    await user.selectOptions(select(), TARGET_ID);
    expect(launchButton().disabled).toBe(false);
  });

  it.each([
    [409, "target_not_authorised", /is not authorised. A Manager must record it/],
    [409, "target_changed", /The target changed while this page was open/],
    [409, "address_not_approved", /without the approval of an admin/],
    [404, "not found", /This target no longer exists/],
    [500, "internal error", /could not be launched/],
  ])("explains %s %s and reads the targets again", async (status, error, text) => {
    const { user, api } = open(analyst, [target(authorised)], `?target=${TARGET_ID}`, {
      [`POST ${base}/scans`]: () => ({ status, body: { error } }),
    });
    const reads = () => api.calls.filter((c) => c.path === `${base}/targets`).length;
    await screen.findByText("Black box · Passive · staging.example.com");
    const before = reads();
    await user.click(launchButton());
    expect((await screen.findByRole("alert")).textContent).toMatch(text);
    await waitFor(() => expect(reads()).toBeGreaterThan(before));
    expect(launchButton().disabled).toBe(false);
  });
});

describe("New gray box scan", () => {
  const authorised = { authorisation_state: "authorised", authorisation: authorisation() } as const;
  const analyst = project({ my_role: "analyst" });
  const users = `${base}/targets/${TARGET_ID}/test-users`;
  const USER = `${users}/${TEST_USER_ID}`;
  function open(p: Project, list: TestUserSummary[], t = target(authorised), extra = {}) {
    const view = setup(p, {
      search: `?target=${TARGET_ID}`,
      extra: {
        [`GET ${base}/targets`]: () => ({ status: 200, body: { targets: [t] } }),
        [`GET ${users}`]: () => ({ status: 200, body: { test_users: list } }),
        [`GET ${USER}/login-test`]: () => ({ status: 200, body: loginTest() }),
        [`POST ${base}/scans`]: () => ({ status: 201, body: grayScan({ status: "queued" }) }),
        ...extra,
      },
    });
    return {
      ...view,
      launches: () =>
        view.api.calls.filter((c) => c.method === "POST" && c.path === `${base}/scans`),
    };
  }
  const gray = async (user: ReturnType<typeof userEvent.setup>) =>
    user.click(await screen.findByRole("radio", { name: "Gray box" }));
  const section = async () => within(await screen.findByRole("region", { name: "Test user" }));
  const box = () => screen.getByRole("checkbox") as HTMLInputElement;
  const other = testUserSummary({ id: "e2", name: "Admin", method: "login_request" });
  const soon = (minutes: number) => new Date(Date.now() + minutes * 60_000).toISOString();

  it("launches as the test user that was chosen", async () => {
    const { user, launches } = open(analyst, [testUserSummary(), other]);
    await gray(user);
    const s = await section();
    expect(s.getByText("Login test passed")).toBeTruthy();
    expect(screen.getByText("Gray box · Passive · staging.example.com as Customer")).toBeTruthy();
    await user.selectOptions(s.getByRole("combobox", { name: "Sign in as" }), "e2");
    expect(
      screen.getByText("Signs in as Admin, then crawl and passive scan · set by the intensity."),
    ).toBeTruthy();
    await user.click(launchButton());
    await waitFor(() => expect(launches()).toHaveLength(1));
    expect(launches()[0]?.body).toEqual({
      mode: "gray_box",
      test_user_id: "e2",
      test_user_version: 3,
      target_id: TARGET_ID,
      target_version: 1,
      intensity: "passive",
      tools: ["zap"],
    });
  });

  it("asks to confirm Full for that user, not for another one nor for black box", async () => {
    const { user } = open(project(), [testUserSummary(), other]);
    await gray(user);
    const s = await section();
    await user.click(screen.getByRole("radio", { name: "Full" }));
    const alert = screen.getByRole("alert").textContent;
    expect(alert).toContain("Full acts as Customer.");
    expect(alert).toContain("Now excluded: /logout.");
    expect(screen.getByRole("link", { name: "Edit excluded paths" }).getAttribute("href")).toBe(
      `/projects/acme-webshop/targets/${TARGET_ID}/edit`,
    );
    expect(launchButton().disabled).toBe(true);
    await user.click(box());
    expect(launchButton().disabled).toBe(false);
    await user.selectOptions(s.getByRole("combobox", { name: "Sign in as" }), "e2");
    expect(box().checked).toBe(false);
    await user.click(box());
    await user.click(screen.getByRole("radio", { name: "Black box" }));
    expect(box().checked).toBe(false);
    expect(screen.getByRole("alert").textContent).toContain("Full sends real attacks.");
    expect(launchButton().disabled).toBe(true);
  });

  it.each([
    ["a Manager", project(), /Add one in Targets › staging-shop\./, true],
    ["an Analyst", analyst, /A Manager of this project adds test users in Targets\./, false],
  ])("without test users, says who adds them: %s", async (_, p, text, link) => {
    const { user } = open(p, []);
    await gray(user);
    const s = await section();
    expect(s.getByText("No test users on this target").parentElement?.textContent).toMatch(text);
    expect(s.queryByRole("link") !== null).toBe(link);
    expect(launchButton().disabled).toBe(true);
  });

  const tested = (status: "failed" | "not_confirmed") => ({
    last_login_test: { status, by: "jdoe", at: "2026-12-04T10:14:18Z" },
  });
  it.each<[string, Partial<TestUserSummary>, string, string]>([
    [
      "not tested",
      { last_login_test: undefined } as object,
      "Not tested since the last change. Run the login test; scans that sign in need a passed test.",
      "Not tested since the last change. Run the login test; scans that sign in need a passed test.",
    ],
    [
      "not confirmed",
      tested("not_confirmed"),
      "Not confirmed. Nothing tells whether the account is signed in. Set how to know it is signed in.",
      "Not confirmed. Nothing tells whether the account is signed in. A Manager of this project must set how to know it is signed in.",
    ],
    [
      "failed",
      tested("failed"),
      "Last login test failed: credentials refused. Edit test user, then test again.",
      "Last login test failed: credentials refused. A Manager of this project must fix the test user.",
    ],
    [
      "unreadable credentials",
      { credentials_readable: false },
      "The credentials of Customer cannot be read. The key of whisker changed since they were typed. Type them again.",
      "The credentials of Customer cannot be read. The key of whisker changed since they were typed. A Manager of this project must type them again.",
    ],
    [
      "an expired certificate",
      { certificate_expires_at: soon(-60) },
      "The client certificate of Customer has expired. Replace the certificate.",
      "The client certificate of Customer has expired. A Manager of this project must replace it.",
    ],
  ])("does not launch with a test user that is: %s", async (_, state, manager, analystText) => {
    for (const [p, text] of [
      [project(), manager],
      [analyst, analystText],
    ] as const) {
      const { user, unmount } = open(p, [testUserSummary(state)], undefined, {
        [`GET ${USER}/login-test`]: () => ({
          status: 200,
          body: loginTest({ status: "failed", reason: "credentials_refused" }),
        }),
      });
      await gray(user);
      const s = await section();
      await waitFor(() => {
        const notices = [...s.queryAllByRole("status"), ...s.queryAllByRole("alert")];
        expect(notices.map((n) => n.textContent)).toContain(text);
      });
      expect(launchButton().disabled).toBe(true);
      unmount();
    }
  });

  it("warns about a token that ends before the scan may, without stopping it", async () => {
    const token = { method: "token", token_expires_at: soon(50.5) } as const;
    const { user, router } = open(project(), [testUserSummary(token)]);
    await gray(user);
    const s = await section();
    expect(
      (await s.findByText(/^The token expires .* in 50 min\.$/)).parentElement?.textContent,
    ).toMatch(
      /Scans stop after 2 h, and whisker cannot renew a pasted token. The scan may lose the session/,
    );
    expect(launchButton().disabled).toBe(false);
    await user.click(s.getByRole("button", { name: "Paste a new token" }));
    expect(router.state.location.pathname).toContain(`/test-users/${TEST_USER_ID}/edit`);
    expect(router.state.location.state).toEqual({ fix: "credentials" });
  });

  it("does not warn about one that lasts longer", async () => {
    const { user } = open(project(), [
      testUserSummary({ method: "token", token_expires_at: soon(180) }),
    ]);
    await gray(user);
    await section();
    expect(screen.queryByText(/The scan may lose the session/)).toBeNull();
  });

  it("says that a method without a browser may not reach the pages behind the login", async () => {
    const { user, router } = open(project(), [testUserSummary({ method: "login_request" })]);
    await gray(user);
    const s = await section();
    expect(
      (await s.findByText("The scan may miss the pages behind the login.")).parentElement
        ?.textContent,
    ).toMatch(/Login request signs in without a browser/);
    expect(launchButton().disabled).toBe(false);
    await user.click(s.getByRole("button", { name: "change the method to Login page" }));
    expect(router.state.location.pathname).toContain(`/test-users/${TEST_USER_ID}/edit`);
  });

  it("tells who can change the method, and nothing when it signs in with a browser", async () => {
    const { user, unmount } = open(analyst, [testUserSummary({ method: "oauth2" })]);
    await gray(user);
    const s = await section();
    expect(
      await s.findByText(/a Manager of this project can change the method to Login page/),
    ).toBeTruthy();
    unmount();
    const other = open(project(), [testUserSummary({ method: "login_page" })]);
    await gray(other.user);
    await section();
    expect(screen.queryByText("The scan may miss the pages behind the login.")).toBeNull();
  });

  it("tests the login here", async () => {
    let now = testUserSummary();
    delete now.last_login_test;
    const { user } = open(analyst, [], undefined, {
      [`GET ${users}`]: () => ({ status: 200, body: { test_users: [now] } }),
      [`POST ${USER}/login-test`]: () => {
        now = testUserSummary();
        return { status: 201, body: loginTest() };
      },
    });
    await gray(user);
    const s = await section();
    await user.click(s.getByRole("button", { name: "Test login" }));
    const panel = await screen.findByRole("dialog", { name: "Login test · Customer" });
    await user.click(await within(panel).findByRole("button", { name: "Close" }));
    expect(s.getByText("Login test passed")).toBeTruthy();
    expect(launchButton().disabled).toBe(false);
  });

  it("does not test the login while a scan uses the test user, but can launch", async () => {
    const in_use_by = { id: "s26", number: 26, status: "running" } as const;
    const { user } = open(project(), [testUserSummary({ in_use_by })]);
    await gray(user);
    const s = await section();
    expect((s.getByRole("button", { name: "Test login" }) as HTMLButtonElement).disabled).toBe(
      true,
    );
    expect(s.getByRole("link", { name: "scan #26" }).getAttribute("href")).toBe(
      "/projects/acme-webshop/scans/s26",
    );
    expect(launchButton().disabled).toBe(false);
  });

  it("does not offer to change it while a scan uses it", async () => {
    const { user } = open(project(), [
      testUserSummary({
        method: "token",
        token_expires_at: soon(50),
        in_use_by: { id: "s26", number: 26, status: "running" },
      }),
    ]);
    await gray(user);
    const s = await section();
    expect(s.getByText(/The scan may lose the session/)).toBeTruthy();
    expect(s.queryByRole("button", { name: "Paste a new token" })).toBeNull();
  });

  it("asks to confirm Full again when the test user becomes another account", async () => {
    let now = testUserSummary();
    const { user } = open(analyst, [], undefined, {
      [`GET ${users}`]: () => ({ status: 200, body: { test_users: [now] } }),
      [`POST ${base}/scans`]: () => {
        now = testUserSummary({ version: 4 });
        return { status: 409, body: { error: "test_user_changed" } };
      },
    });
    await gray(user);
    await section();
    await user.click(screen.getByRole("radio", { name: "Full" }));
    await user.click(box());
    await user.click(launchButton());
    expect(await screen.findByText(/^The test user changed while this page was open/)).toBeTruthy();
    await waitFor(() => expect(box().checked).toBe(false));
    expect(launchButton().disabled).toBe(true);
  });

  it("says that a login test did not start only for its test user", async () => {
    const { user } = open(analyst, [testUserSummary(), other], undefined, {
      [`POST ${USER}/login-test`]: () => ({ status: 409, body: { error: "test_user_outdated" } }),
    });
    await gray(user);
    const s = await section();
    await user.click(s.getByRole("button", { name: "Test login" }));
    const text = /^The target has changed since the credentials were typed/;
    expect(await s.findByText(text)).toBeTruthy();
    await user.selectOptions(s.getByRole("combobox", { name: "Sign in as" }), "e2");
    expect(s.queryByText(text)).toBeNull();
  });

  it("needs the sign-in hosts approved, which black box does not", async () => {
    const t = target({ ...authorised, sign_in_hosts: [privateHost("pending")] });
    const { user } = open(project(), [testUserSummary()], t);
    await screen.findByText("Black box · Passive · staging.example.com");
    expect(launchButton().disabled).toBe(false);
    expect(screen.queryByText(/Waiting for an admin/)).toBeNull();
    await gray(user);
    await section();
    expect(screen.getByText(/Waiting for an admin/)).toBeTruthy();
    expect(launchButton().disabled).toBe(true);
  });

  it("says why the API refused it, and not in the other mode", async () => {
    const { user } = open(project(), [testUserSummary()], undefined, {
      [`POST ${base}/scans`]: () => ({ status: 409, body: { error: "login_test_not_passed" } }),
    });
    await gray(user);
    await section();
    await user.click(launchButton());
    expect(
      await screen.findByText(/The last login test of this test user is not passed/),
    ).toBeTruthy();
    await user.click(screen.getByRole("radio", { name: "Black box" }));
    expect(screen.queryByText(/The last login test of this test user/)).toBeNull();
  });
});

describe("New white box scan", () => {
  const authorised = { authorisation_state: "authorised", authorisation: authorisation() } as const;
  const users = `${base}/targets/${TARGET_ID}/test-users`;
  function open(list: TestUserSummary[] = [testUserSummary()], t = target(authorised), extra = {}) {
    const view = setup(project(), {
      search: `?target=${TARGET_ID}`,
      extra: {
        [`GET ${base}/targets`]: () => ({ status: 200, body: { targets: [t] } }),
        [`GET ${users}`]: () => ({ status: 200, body: { test_users: list } }),
        [`POST ${base}/scans`]: () => ({ status: 201, body: whiteScan({ status: "queued" }) }),
        ...extra,
      },
    });
    const launched = () =>
      view.api.calls.filter((c) => c.method === "POST" && c.path === `${base}/scans`);
    return { ...view, launched };
  }
  const radio = (name: string) => screen.findByRole("radio", { name });
  const white = async (user: ReturnType<typeof userEvent.setup>) => {
    await user.click(await radio("White box"));
    return within(await screen.findByRole("region", { name: "Test user · optional" }));
  };
  const send = async () => {
    await choose(archive());
    FakeXHR.last().respond(201, upload());
    await screen.findByText(/^White box · .* · acme-webshop-src\.zip/);
  };

  it("needs the source code, and launches without signing in by default", async () => {
    const { user, launched } = open();
    const s = await white(user);
    expect(
      screen.getByText(
        "White box · Passive · no source code · staging.example.com · without signing in",
      ),
    ).toBeTruthy();
    expect(launchButton().disabled).toBe(true);
    expect(screen.getByText(/whisker cannot check that they match/)).toBeTruthy();
    expect(screen.getByText(/ZAP can find almost none of the flaws/)).toBeTruthy();
    expect(s.getByText(/^ZAP tests the target without signing in/)).toBeTruthy();
    expect(s.queryByRole("button", { name: "Test login" })).toBeNull();
    // What correlation needs cannot be left out.
    expect(screen.getAllByText("· always on")).toHaveLength(2);
    expect(screen.queryByRole("checkbox", { name: /Opengrep|ZAP/ })).toBeNull();
    await user.click(await screen.findByRole("checkbox", { name: /Trivy · dependencies/ }));
    await send();
    await user.click(launchButton());
    await waitFor(() => expect(launched()).toHaveLength(1));
    expect(launched()[0]?.body).toEqual({
      mode: "white_box",
      upload_id: UPLOAD_ID,
      target_id: TARGET_ID,
      target_version: 1,
      intensity: "passive",
      tools: ["opengrep", "zap", "trivy-secrets"],
    });
  });

  it("signs in as the test user that is chosen, and confirms Full for it", async () => {
    const { user, launched } = open();
    const s = await white(user);
    await send();
    await user.click(await radio("Full"));
    expect(screen.queryByText(/ZAP can find almost none of the flaws/)).toBeNull();
    expect(screen.getByRole("alert").textContent).toContain("Full sends real attacks.");
    const box = () => screen.getByRole("checkbox", { name: /I understand/ }) as HTMLInputElement;
    await user.click(box());
    expect(launchButton().disabled).toBe(false);

    await user.selectOptions(s.getByRole("combobox", { name: "Sign in as" }), TEST_USER_ID);
    expect(box().checked).toBe(false);
    expect(screen.getByRole("alert").textContent).toContain("Full acts as Customer.");
    expect(s.getByText(/^ZAP does not attack the sign-in of this user/)).toBeTruthy();
    expect(s.getByText("Login test passed")).toBeTruthy();
    expect(
      screen.getByText(/^Signs in as Customer, then crawl, passive and active scan/),
    ).toBeTruthy();
    expect(
      screen.getByText(/staging\.example\.com · as Customer · check the box above to launch$/),
    ).toBeTruthy();
    await user.click(box());
    await user.click(launchButton());
    await waitFor(() => expect(launched()).toHaveLength(1));
    expect(launched()[0]?.body).toMatchObject({
      test_user_id: TEST_USER_ID,
      test_user_version: 3,
      intensity: "full",
      accept_data_changes: true,
    });
  });

  it("does not launch as a user that cannot sign in, but can without one", async () => {
    const t = target({ ...authorised, sign_in_hosts: [privateHost("pending")] });
    const { user } = open([testUserSummary({ last_login_test: undefined } as object)], t);
    const s = await white(user);
    await send();
    expect(launchButton().disabled).toBe(false);
    const select = s.getByRole("combobox", { name: "Sign in as" });
    await user.selectOptions(select, TEST_USER_ID);
    expect(s.getByText(/scans that sign in need a passed test/)).toBeTruthy();
    expect(screen.getByText(/Waiting for an admin/)).toBeTruthy();
    expect(launchButton().disabled).toBe(true);
    await user.selectOptions(select, "Without signing in");
    expect(launchButton().disabled).toBe(false);
  });

  it("needs no test users, and keeps the choices of each mode", async () => {
    const { user } = open([]);
    const s = await white(user);
    expect(s.getByText(/This target has no test users\./)).toBeTruthy();
    await send();
    expect(launchButton().disabled).toBe(false);
    await user.click(await radio("Gray box"));
    expect(await screen.findByText("No test users on this target")).toBeTruthy();
    await user.click(await radio("SAST only"));
    expect(screen.getByText("SAST · 3 tools · acme-webshop-src.zip")).toBeTruthy();
  });

  it("says why the API refused it", async () => {
    const { user } = open(undefined, undefined, {
      [`POST ${base}/scans`]: () => ({ status: 409, body: { error: "upload_used" } }),
    });
    await white(user);
    await send();
    await user.click(launchButton());
    expect(await screen.findByText(/already used by another scan/)).toBeTruthy();
  });
});
