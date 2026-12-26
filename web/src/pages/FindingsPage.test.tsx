import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { setSession } from "../api/client.ts";
import type { Vulnerability } from "../features/findings/format.ts";
import type { Project } from "../features/projects/format.ts";
import type { Scan } from "../features/scans/format.ts";
import { adminUser, fakeApi } from "../test/fakeApi.ts";
import { check, filterButton } from "../test/filters.ts";
import {
  dependencyVulnerability,
  secretVulnerability,
  targetVulnerability,
  vulnerability,
  vulnerabilityList,
} from "../test/findings.ts";
import { project, PROJECT_ID, regularUser } from "../test/projects.ts";
import { renderApp } from "../test/render.tsx";
import { job, scaJob, scan, targetScan, SCAN_ID, secretsJob } from "../test/scans.ts";

afterEach(() => {
  setSession(null);
  vi.unstubAllGlobals();
});

const base = `/api/v1/projects/${PROJECT_ID}`;
const id = (n: number) => `5c1c2b1e-0000-4000-8000-${String(n).padStart(12, "0")}`;

function setup(
  p: Project,
  scans: Scan[],
  // By scan ID; "" for the open ones, those of the fixture scan unless given.
  found: Record<string, Vulnerability[]> = {},
  { me = regularUser, path = `/projects/${p.name}`, extra = {} } = {} as {
    me?: typeof adminUser;
    path?: string;
    extra?: Parameters<typeof fakeApi>[0];
  },
) {
  const routes: Parameters<typeof fakeApi>[0] = {
    "GET /api/v1/auth/me": () => ({ status: 200, body: me }),
    "GET /api/v1/projects": (req) => {
      const name = new URL(req.url).searchParams.get("name");
      return { status: 200, body: { projects: name === p.name ? [p] : [] } };
    },
    [`GET ${base}/scans`]: () => ({ status: 200, body: { scans, total: scans.length } }),
  };
  for (const s of scans) {
    routes[`GET ${base}/scans/${s.id}`] = () => ({ status: 200, body: s });
  }
  routes[`GET ${base}/vulnerabilities`] = (req) => {
    const query = new URL(req.url).searchParams;
    const all = found[query.get("scan_id") ?? ""] ?? found[SCAN_ID] ?? [];
    const offset = Number(query.get("offset") ?? 0);
    return { status: 200, body: vulnerabilityList(all, offset) };
  };
  const api = fakeApi({ ...routes, ...extra });
  const app = renderApp(path);
  return { api, ...app, user: userEvent.setup() };
}

it("says who found each one of a target, and filters by it and by mode", async () => {
  const customer = { signed_in: true, test_user: "Customer" };
  const list = {
    ...vulnerabilityList([
      targetVulnerability({ found_as: [{ signed_in: false }, customer] }),
      vulnerability({ id: "v2" }),
    ]),
    found_as: [{ signed_in: false }, customer],
  };
  const { api, user, router } = setup(project(), [scan()], undefined, {
    path: "/projects/acme-webshop/findings",
    extra: { [`GET ${base}/vulnerabilities`]: () => ({ status: 200, body: list }) },
  });
  const table = within(await screen.findByRole("table"));
  expect(table.getByRole("columnheader", { name: "Found as" })).toBeTruthy();
  const row = within(table.getAllByRole("row")[1] as HTMLElement);
  expect(row.getByText("Without signing in")).toBeTruthy();
  expect(row.getByText("Customer")).toBeTruthy();
  await user.click(screen.getByRole("button", { name: /^Found as/ }));
  await user.click(screen.getByRole("checkbox", { name: "Customer" }));
  await user.click(screen.getByRole("button", { name: /^Mode/ }));
  await user.click(screen.getByRole("checkbox", { name: "Gray box" }));
  expect(router.state.location.search).toBe("?mode=gray_box&found_as=user%3ACustomer");
  await waitFor(() => expect(api.calls.at(-1)?.search).toContain("mode=gray_box"));
  expect(api.calls.at(-1)?.search).toContain("found_as=user%3ACustomer");
});

it("does not say who found them in a project without targets", async () => {
  setup(project(), [scan()]);
  await screen.findByRole("button", { name: /^Mode/ });
  expect(screen.queryByText("Found as")).toBeNull();
});

/** The scan and offset of each list request; null is the open vulnerabilities. */
const listCalls = (api: ReturnType<typeof fakeApi>) =>
  api.calls
    .filter((c) => c.path.endsWith("/vulnerabilities"))
    .map((c) => {
      const query = new URLSearchParams(c.search);
      return [query.get("scan_id"), Number(query.get("offset"))];
    });

const optionTexts = () =>
  within(screen.getByRole("combobox", { name: "Scan" }))
    .getAllByRole("option")
    .map((o) => o.textContent);

const outcome = async (text: RegExp) =>
  (await screen.findByText(text)).closest("[role=status]")?.textContent;

const OPEN = "Open + Confirmed · most severe first";
const SCAN_13 = "scan #13 · 19 Dec 2026, 18:01 · most severe first";

describe("FindingsPage", () => {
  it("is the landing tab and lists the project's open vulnerabilities", async () => {
    const sqli = vulnerability();
    const xss = vulnerability({
      title: "Reflected XSS in search",
      severity: "medium",
      new: true,
      cwe: [79, 80],
      owasp: undefined,
      cvss: {
        v3_1: { vector: "CVSS:3.1/AV:N", score: 6.1, estimated: false, adjusted: false },
        v4_0: { vector: "CVSS:4.0/AV:N", score: 5.0, estimated: false, adjusted: false },
      },
      location: { ...sqli.location, file: "src/views/search/results.js", start_line: 7 },
    });
    const { api, router } = setup(project(), [scan()], { "": [sqli, xss] });

    const table = within(await screen.findByRole("table"));
    expect(router.state.location.pathname).toBe("/projects/acme-webshop/findings");
    const tabs = screen.getByRole("navigation", { name: "Project sections" });
    expect(within(tabs).getByRole("link", { name: "Findings" }).getAttribute("aria-current")).toBe(
      "page",
    );
    expect(screen.getByRole("navigation", { name: "Breadcrumb" }).textContent).toBe(
      "Projects / acme-webshop / Findings",
    );
    expect(table.getAllByRole("columnheader").map((h) => h.textContent)).toEqual([
      "Severity",
      "Finding",
      "Location",
      "CWE / OWASP",
      "CVSS 4.0",
      "Status",
    ]);
    const [, first, second] = table.getAllByRole("row").map((r) => within(r));
    expect(first?.getByText("Critical")).toBeTruthy();
    expect(
      first
        ?.getByRole("link", { name: "SQL injection in product sort parameter" })
        .getAttribute("href"),
    ).toBe(`/projects/acme-webshop/findings/${sqli.id}`);
    expect(first?.getByText("SAST · Opengrep")).toBeTruthy();
    expect(first?.getByTitle("src/routes/products.js:42").textContent).toBe(
      "src/routes/products.js:42",
    );
    expect(first?.getByText("CWE-89")).toBeTruthy();
    expect(first?.getByText("A05 Injection")).toBeTruthy();
    expect(first?.getByText("9.3")).toBeTruthy();
    expect(first?.getByText("Open")).toBeTruthy();
    expect(first?.queryByText("New")).toBeNull();
    expect(second?.getByText("New")).toBeTruthy();
    expect(second?.getByText("CWE-79, CWE-80")).toBeTruthy();
    expect(second?.getByText("Not mapped")).toBeTruthy();
    expect(second?.getByText("5.0")).toBeTruthy();

    const select = screen.getByRole("combobox", { name: "Scan" }) as HTMLSelectElement;
    expect(select.selectedOptions[0]?.textContent).toBe("Any");
    expect(optionTexts()).toEqual(["Any", "#13"]);
    expect(screen.queryByRole("link", { name: "Scan details" })).toBeNull();
    expect(screen.getByText(`Showing 1–2 of 2 vulnerabilities · ${OPEN}`)).toBeTruthy();
    expect(listCalls(api)).toEqual([[null, 0]]);
  });

  it("lists what a scan found, fixed ones too", async () => {
    const { api } = setup(
      project(),
      [scan()],
      { [SCAN_ID]: [vulnerability({ status: "fixed" })] },
      { path: `/projects/acme-webshop/findings?scan=${SCAN_ID}` },
    );
    const table = within(await screen.findByRole("table"));
    expect(table.getByText("Fixed")).toBeTruthy();
    expect(screen.getByText(`Showing 1–1 of 1 vulnerabilities · ${SCAN_13}`)).toBeTruthy();
    expect(screen.getByRole("link", { name: "Scan details" }).getAttribute("href")).toBe(
      `/projects/acme-webshop/scans/${SCAN_ID}`,
    );
    expect(listCalls(api)).toEqual([[SCAN_ID, 0]]);
  });

  it("shows dependencies and secrets with their category and location", async () => {
    setup(project(), [scan()], { [SCAN_ID]: [secretVulnerability(), dependencyVulnerability()] });
    const table = within(await screen.findByRole("table"));
    const [, secret, sca] = table.getAllByRole("row").map((r) => within(r));
    expect(secret?.getByText("Secrets · Trivy")).toBeTruthy();
    expect(secret?.getByTitle("config/storage/aws.js:7")).toBeTruthy();
    expect(secret?.queryByText("est.")).toBeNull();
    expect(sca?.getByText("SCA · Trivy")).toBeTruthy();
    expect(sca?.getByTitle("lodash@4.17.15")).toBeTruthy();
    expect(sca?.getByText("8.3")).toBeTruthy();
    expect(sca?.getByText("est.").title).toBe("Estimated: derived from the other CVSS version");
  });

  it("marks a score as estimated only in the version that is", async () => {
    setup(project({ cvss_version: "3.1" }), [scan()], { [SCAN_ID]: [dependencyVulnerability()] });
    const table = within(await screen.findByRole("table"));
    expect(table.getByText("7.4")).toBeTruthy();
    expect(table.queryByText("est.")).toBeNull();
  });

  it("marks an adjusted score only in the version that is", async () => {
    const f = vulnerability();
    f.cvss.v4_0 = { ...f.cvss.v4_0, score: 5.1, adjusted: true };
    f.severity = "medium";
    setup(project(), [scan()], { [SCAN_ID]: [f, vulnerability()] });
    const table = within(await screen.findByRole("table"));
    expect(table.getByText("5.1").parentElement?.textContent).toBe("5.1adj.");
    expect(table.getAllByText("adj.")).toHaveLength(1);
  });

  it("shows scores in the project's CVSS version", async () => {
    setup(project({ cvss_version: "3.1" }), [scan()], { [SCAN_ID]: [vulnerability()] });
    const table = within(await screen.findByRole("table"));
    expect(table.getByRole("columnheader", { name: "CVSS 3.1" })).toBeTruthy();
    expect(table.getByText("9.8")).toBeTruthy();
  });

  it("says that a newer scan is running", async () => {
    const running = scan({
      id: id(14),
      number: 14,
      status: "running",
      finished_at: undefined,
      jobs: [job({ status: "running", findings: undefined, files: undefined })],
    });
    const { api } = setup(project(), [running, scan()], { [SCAN_ID]: [vulnerability()] });
    await screen.findByRole("table");
    const notice = screen.getByText(/Scan #14 is running/).closest("[role=status]") as HTMLElement;
    expect(notice.textContent).toBe("Scan #14 is running. View progress");
    expect(within(notice).getByRole("link", { name: "View progress" }).getAttribute("href")).toBe(
      `/projects/acme-webshop/scans/${id(14)}`,
    );
    // The running scan is not offered: it has no findings yet.
    expect(optionTexts()).toEqual(["Any", "#13"]);
    expect(listCalls(api)).toEqual([[null, 0]]);
  });

  it("names the selected scan when a newer one is running", async () => {
    const queued = scan({ id: id(14), number: 14, status: "queued", finished_at: undefined });
    setup(
      project(),
      [queued, scan()],
      { [SCAN_ID]: [vulnerability()] },
      { path: `/projects/acme-webshop/findings?scan=${SCAN_ID}` },
    );
    const notice = (await screen.findByText(/Scan #14 is queued/)).closest("[role=status]");
    expect(notice?.textContent).toBe("Scan #14 is queued. Showing scan #13. View progress");
  });

  it("lists again when a scan finishes", async () => {
    const running = scan({ id: id(14), number: 14, status: "running", finished_at: undefined });
    const scans = [running, scan()];
    const found = { "": [vulnerability()] };
    const { api, qc } = setup(project(), scans, found);
    await screen.findByRole("table");
    scans[0] = scan({ id: id(14), number: 14 });
    found[""] = [vulnerability({ title: "Found by scan 14", new: true })];
    await qc.invalidateQueries({ queryKey: ["scans"] });
    expect(await screen.findByRole("link", { name: "Found by scan 14" })).toBeTruthy();
    expect(listCalls(api)).toEqual([
      [null, 0],
      [null, 0],
    ]);
  });

  it("lists again when an older scan finishes last", async () => {
    const running = scan({ id: id(12), number: 12, status: "running", finished_at: undefined });
    running.jobs = [job({ status: "running", findings: undefined, files: undefined })];
    const scans = [scan(), running];
    const found = { "": [vulnerability()] };
    const { qc } = setup(project(), scans, found);
    await screen.findByRole("table");
    expect(await outcome(/Scan #12 is running/)).toBe("Scan #12 is running. View progress");
    scans[1] = scan({ id: id(12), number: 12 });
    found[""] = [vulnerability({ title: "Found by scan 12" })];
    await qc.invalidateQueries({ queryKey: ["scans"] });
    expect(await screen.findByRole("link", { name: "Found by scan 12" })).toBeTruthy();
    expect(screen.queryByText(/Scan #12 is running/)).toBeNull();
  });

  it("never shows one project's rows in another", async () => {
    const other = project({ id: id(2), name: "billing-api" });
    let answer: (() => void) | undefined;
    const many = Array.from({ length: 74 }, (_, i) => vulnerability({ title: `Finding ${i + 1}` }));
    const { router, user, qc } = setup(
      project(),
      [scan()],
      { "": many },
      {
        extra: {
          "GET /api/v1/projects": (req) => {
            const name = new URL(req.url).searchParams.get("name");
            return {
              status: 200,
              body: { projects: [project(), other].filter((x) => x.name === name) },
            };
          },
          [`GET /api/v1/projects/${other.id}/scans`]: () => ({
            status: 200,
            body: { scans: [scan()], total: 1 },
          }),
          [`GET /api/v1/projects/${other.id}/vulnerabilities`]: async (req) => {
            if (answer) await new Promise<void>((resolve) => (answer = resolve));
            const first = new URL(req.url).searchParams.get("offset") === "0";
            const rows = first ? [vulnerability({ title: "Of billing" })] : [];
            return { status: 200, body: { ...vulnerabilityList(rows), total: 1 } };
          },
        },
      },
    );
    await screen.findByRole("table");
    // Its project and scans are cached, so the page does not go blank.
    await router.navigate("/projects/billing-api/findings");
    await screen.findByRole("link", { name: "Of billing" });
    await router.navigate("/projects/acme-webshop/findings");
    await screen.findByRole("link", { name: "Finding 1" });
    await user.click(screen.getByRole("button", { name: "Next" }));
    await screen.findByRole("link", { name: "Finding 51" });
    qc.removeQueries({ queryKey: ["findings", other.id] });
    answer = () => {};
    await router.navigate("/projects/billing-api/findings");
    await waitFor(() => expect(screen.getByText("billing-api", { selector: "h1" })).toBeTruthy());
    expect(screen.queryByRole("link", { name: /^Finding \d/ })).toBeNull();
    answer();
    expect(await screen.findByRole("link", { name: "Of billing" })).toBeTruthy();
  });

  it("says that nothing is open when a running scan has fixed it all", async () => {
    const running = scan({ id: id(14), number: 14, status: "running", finished_at: undefined });
    setup(project(), [running, scan()], { "": [] });
    expect(await screen.findByText("No open findings")).toBeTruthy();
    expect(screen.queryByText(/found nothing/)).toBeNull();
  });

  it("follows ?scan= and the selector", async () => {
    const older = scan({ id: id(12), number: 12, created_at: "2026-12-18T10:41:00Z" });
    const { api, router, user } = setup(
      project(),
      [scan(), older],
      { [SCAN_ID]: [vulnerability()], [id(12)]: [vulnerability({ title: "Older finding" })] },
      { path: `/projects/acme-webshop/findings?scan=${id(12)}` },
    );
    expect(await screen.findByRole("link", { name: "Older finding" })).toBeTruthy();
    await user.selectOptions(screen.getByRole("combobox", { name: "Scan" }), SCAN_ID);
    expect(
      await screen.findByRole("link", { name: "SQL injection in product sort parameter" }),
    ).toBeTruthy();
    expect(router.state.location.search).toBe(`?scan=${SCAN_ID}`);
    expect(screen.queryByRole("link", { name: "Older finding" })).toBeNull();
    expect(listCalls(api)).toEqual([
      [id(12), 0],
      [SCAN_ID, 0],
    ]);
    await user.selectOptions(screen.getByRole("combobox", { name: "Scan" }), "Any");
    expect(await screen.findByText(`Showing 1–1 of 1 vulnerabilities · ${OPEN}`)).toBeTruthy();
    expect(router.state.location.search).toBe("");
  });

  it("loads a linked scan older than the newest page", async () => {
    const old = scan({ id: id(3), number: 3, created_at: "2026-11-02T09:00:00Z" });
    setup(
      project(),
      [scan()],
      { [id(3)]: [vulnerability({ title: "Old finding" })] },
      {
        path: `/projects/acme-webshop/findings?scan=${id(3)}`,
        extra: {
          [`GET ${base}/scans/${id(3)}`]: () => ({ status: 200, body: old }),
        },
      },
    );
    expect(await screen.findByRole("link", { name: "Old finding" })).toBeTruthy();
    expect(optionTexts()).toEqual(["Any", "#3", "#13"]);
  });

  it("does not show another scan when the linked one is missing", async () => {
    const { api, router, user } = setup(
      project(),
      [scan()],
      { [SCAN_ID]: [vulnerability()] },
      {
        path: `/projects/acme-webshop/findings?scan=${id(99)}`,
      },
    );
    expect(
      await screen.findByText(/This scan does not exist, or you do not have access to it./),
    ).toBeTruthy();
    expect(screen.queryByRole("table")).toBeNull();
    expect(listCalls(api)).toEqual([]);
    await user.click(screen.getByRole("link", { name: "Show all open findings" }));
    expect(router.state.location.search).toBe("");
    expect(await screen.findByRole("table")).toBeTruthy();
  });

  it("pages through 50 findings at a time", async () => {
    const many = Array.from({ length: 74 }, (_, i) => vulnerability({ title: `Finding ${i + 1}` }));
    const { api, user } = setup(project(), [scan()], { [SCAN_ID]: many });
    expect(await screen.findByText(`Showing 1–50 of 74 vulnerabilities · ${OPEN}`)).toBeTruthy();
    expect(screen.getByRole("button", { name: "Previous" }).hasAttribute("disabled")).toBe(true);
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(await screen.findByText(`Showing 51–74 of 74 vulnerabilities · ${OPEN}`)).toBeTruthy();
    expect(screen.getByRole("link", { name: "Finding 51" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Next" }).hasAttribute("disabled")).toBe(true);
    expect(listCalls(api)).toEqual([
      [null, 0],
      [null, 50],
    ]);
  });

  it("offers New scan when the project has no scans", async () => {
    const { router, user } = setup(project(), []);
    const text = await screen.findByText("Run a scan to see findings here.");
    const empty = within(text.parentElement as HTMLElement);
    expect(empty.getByText("No scans yet")).toBeTruthy();
    await user.click(empty.getByRole("button", { name: "New scan" }));
    expect(router.state.location.pathname).toBe("/projects/acme-webshop/scans/new");
  });

  it.each([
    ["viewer", project({ my_role: "viewer" })],
    ["archived", project({ archived_at: "2026-12-20T10:00:00Z" })],
  ])("has no New scan button for a %s project", async (_, p) => {
    setup(p, []);
    const text = await screen.findByText("Run a scan to see findings here.");
    expect(within(text.parentElement as HTMLElement).queryByRole("button")).toBeNull();
    expect(screen.queryByRole("button", { name: "New scan" })).toBeNull();
  });

  it("waits for the first scan to finish", async () => {
    const queued = scan({
      number: 1,
      status: "queued",
      started_at: undefined,
      finished_at: undefined,
      jobs: [
        job({
          status: "queued",
          findings: undefined,
          files: undefined,
          started_at: undefined,
          finished_at: undefined,
        }),
      ],
    });
    const { api } = setup(project(), [queued]);
    const notice = await screen.findByRole("status");
    expect(notice.textContent).toBe(
      "Scan #1 is queued. Its findings appear here when it finishes. View progress",
    );
    expect(screen.queryByRole("table")).toBeNull();
    expect(listCalls(api)).toEqual([]);
  });

  it("says what a finished scan without findings scanned", async () => {
    setup(project(), [scan({ jobs: [job({ findings: 0 })] })], { [SCAN_ID]: [] });
    expect(await screen.findByText("No findings in scan #13")).toBeTruthy();
    expect(
      screen.getByText("Opengrep scanned 4,180 files and found nothing. 31 files were skipped."),
    ).toBeTruthy();
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("counts only the files of the tools that report them", async () => {
    const all = scan({
      jobs: [job({ findings: 0 }), scaJob({ findings: 0 }), secretsJob({ findings: 0 })],
    });
    const { unmount } = setup(project(), [all], { [SCAN_ID]: [] });
    expect(
      await screen.findByText(
        "Opengrep and Trivy scanned 4,180 files and found nothing. 31 files were skipped.",
      ),
    ).toBeTruthy();
    unmount();
    vi.unstubAllGlobals();
    setup(project(), [scan({ jobs: [scaJob({ findings: 0 }), secretsJob({ findings: 0 })] })], {
      [SCAN_ID]: [],
    });
    expect(await screen.findByText("Trivy found nothing.")).toBeTruthy();
  });

  it.each([
    ["timeout", /ZAP reached the time limit. The findings until then are kept/],
    ["session_lost", /ZAP lost its session. The findings until then are kept/],
  ] as const)(
    "says that the results of a scan of a target are partial: %s",
    async (reason, text) => {
      const zap = job({ tool: "zap", status: "failed", fail_reason: reason, partial: true });
      setup(project(), [targetScan({ status: "failed", fail_reason: "tool_failed", jobs: [zap] })]);
      expect(await screen.findByText(text)).toBeTruthy();
      expect(screen.queryByText(/tools that/)).toBeNull();
    },
  );

  it("explains a failed scan's partial findings", async () => {
    const failed = scan({
      status: "failed",
      fail_reason: "tool_failed",
      jobs: [
        job({ status: "failed", fail_reason: "timeout", findings: undefined, files: undefined }),
      ],
    });
    const { unmount } = setup(
      project(),
      [failed],
      { [SCAN_ID]: [] },
      { path: `/projects/acme-webshop/findings?scan=${SCAN_ID}` },
    );
    expect(await outcome(/Scan #13 failed/)).toBe(
      "Scan #13 failed: Opengrep timed out. Showing findings from the tools that finished.",
    );
    expect(await screen.findByText("No findings in scan #13")).toBeTruthy();
    unmount();
    vi.unstubAllGlobals();

    // The project's list keeps what earlier scans found with that tool.
    const earlier = scan({ id: id(22), number: 12 });
    const { unmount: unmountAny } = setup(project(), [failed, earlier], { "": [vulnerability()] });
    expect(await outcome(/Scan #13 failed/)).toBe(
      "Scan #13 failed: Opengrep timed out. Findings of the tools that did not finish are from earlier scans.",
    );
    unmountAny();
    vi.unstubAllGlobals();

    setup(project(), [{ ...failed, number: 1 }], { "": [] });
    expect(await outcome(/Scan #1 failed/)).toBe(
      "Scan #1 failed: Opengrep timed out. Showing findings from the tools that finished.",
    );
  });

  it("explains the newest scan of each mode", async () => {
    const zap = scan({
      id: id(21),
      number: 14,
      mode: "black_box",
      jobs: [job({ tool: "zap", findings: 0, files: undefined })],
    });
    const failed = scan({
      status: "failed",
      fail_reason: "tool_failed",
      jobs: [
        job({ status: "failed", fail_reason: "timeout", findings: undefined, files: undefined }),
      ],
    });
    const { unmount: unmountFailed } = setup(project(), [zap, failed], { "": [vulnerability()] });
    // A good scan of a target does not hide that the code's failed.
    expect(await outcome(/Scan #13 failed/)).toContain("Opengrep timed out");
    unmountFailed();
    vi.unstubAllGlobals();

    // The first scan of a target has no earlier ones, whatever its number.
    const first = scan({
      ...zap,
      status: "failed",
      fail_reason: "tool_failed",
      jobs: [job({ tool: "zap", status: "failed", fail_reason: "target_unreachable" })],
    });
    const { unmount } = setup(project(), [first, scan()], { "": [vulnerability()] });
    expect(await outcome(/Scan #14 failed/)).toBe(
      "Scan #14 failed: ZAP could not reach the target. Showing findings from the tools that finished.",
    );
    unmount();
    vi.unstubAllGlobals();

    // Nor does it say that nothing was found when the code's findings are solved.
    setup(project(), [zap, scan({ jobs: [job({ findings: 3 })] })], { "": [] });
    expect(await screen.findByText("No open findings")).toBeTruthy();
  });

  it("warns when the start URL of the target only gave errors", async () => {
    const zap = scan({
      mode: "black_box",
      jobs: [job({ tool: "zap", findings: 0, files: undefined, start_error: 403 })],
    });
    setup(project(), [zap], { "": [] });
    expect(await outcome(/may have missed flaws/)).toBe(
      "Scan #13 may have missed flaws. The start URL answered 403. Scan details",
    );
    expect(await screen.findByText("No findings in scan #13")).toBeTruthy();
  });

  it("explains a rejected upload", async () => {
    const rejected = scan({
      status: "failed",
      fail_reason: "upload_rejected",
      jobs: [job({ status: "cancelled", findings: undefined, files: undefined })],
    });
    setup(project(), [rejected, scan({ id: id(22), number: 12 })], { "": [vulnerability()] });
    expect(await outcome(/Scan #13 failed/)).toBe(
      "Scan #13 failed: the upload was rejected. No tool ran. Showing findings from earlier scans.",
    );
  });

  it("explains a cancelled scan's partial findings", async () => {
    const cancelled = scan({
      id: id(20),
      status: "cancelled",
      cancelled_by: { id: adminUser.id, username: "jdoe" },
    });
    setup(
      project(),
      [cancelled],
      { [id(20)]: [vulnerability()] },
      { path: `/projects/acme-webshop/findings?scan=${id(20)}` },
    );
    expect(await outcome(/was cancelled/)).toBe(
      "Scan #13 was cancelled. Showing findings from the tools that finished.",
    );
  });

  const queries = (api: ReturnType<typeof fakeApi>) =>
    api.calls
      .filter((c) => c.path.endsWith("/vulnerabilities"))
      .map((c) => {
        // A repeated parameter reads "a,b".
        const query = new URLSearchParams(c.search);
        const { limit, ...rest } = Object.fromEntries(
          [...query.keys()].map((key) => [key, query.getAll(key).join()]),
        );
        expect(limit).toBe("50");
        return rest;
      });

  it("counts each severity above the table", async () => {
    setup(project(), [scan()], {
      "": [vulnerability(), secretVulnerability({ severity: "none" })],
    });
    const summary = within(await screen.findByLabelText("Vulnerabilities by severity"));
    expect(
      summary.getAllByRole("term").map((x) => [x.textContent, x.nextElementSibling?.textContent]),
    ).toEqual([
      ["Critical", "1"],
      ["High", "0"],
      ["Medium", "0"],
      ["Low", "0"],
      ["None", "1"],
    ]);
  });

  it("filters, keeps the filters in the URL and goes back to the first page", async () => {
    const many = Array.from({ length: 74 }, () => vulnerability());
    const { api, router, user } = setup(project(), [scan()], { "": many });
    const pick = (name: string, option: string) =>
      user.selectOptions(screen.getByRole("combobox", { name }), option);
    await screen.findByRole("table");
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(router.state.location.search).toBe("?page=2");
    await check(user, "Severity", "Critical");
    expect(router.state.location.search).toBe("?severity=critical");
    await check(user, "Status", "All");
    await check(user, "Category", "Secrets", "SAST");
    await check(user, "Tool", "Trivy (secrets)");
    await check(user, "CWE", "CWE-89");
    await check(user, "OWASP", "A05 Injection");
    await pick("CVSS", "7.0–8.9");
    await pick("Scan", "#13");
    await user.click(screen.getByRole("checkbox", { name: "New in latest scan" }));
    await waitFor(() =>
      expect(queries(api).at(-1)).toEqual({
        offset: "0",
        severity: "critical",
        status: "open,confirmed,false-positive,accepted-risk,fixed",
        category: "sast,secrets",
        tool: "trivy-secrets",
        cwe: "89",
        owasp: "A05",
        cvss: "7.0-8.9",
        scan_id: SCAN_ID,
        new: "true",
      }),
    );
    expect(router.state.location.search).toContain("status=all&category=sast&category=secrets&");
    await check(user, "Severity", "All");
    expect(router.state.location.search).not.toContain("severity");
  });

  it("checks several values without closing the list, with the keyboard alone", async () => {
    const { api, router, user } = setup(project(), [scan()], { "": [vulnerability()] });
    await screen.findByRole("table");
    const category = filterButton("Category");
    expect(category.textContent).toBe("AllAll");
    category.focus();
    await user.keyboard("{Enter}");
    const list = within(screen.getByRole("group", { name: "Category" }));
    const box = (name: string) => list.getByRole<HTMLInputElement>("checkbox", { name });
    expect(document.activeElement).toBe(box("All"));
    expect(box("All").checked).toBe(true);
    await user.keyboard("{ArrowDown} {ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown} ");
    expect([box("All").checked, box("SAST").checked, box("SCA").checked]).toEqual([
      false,
      true,
      false,
    ]);
    expect(router.state.location.search).toBe("?category=sast&category=dast");
    await waitFor(() =>
      expect(queries(api).at(-1)).toEqual({ offset: "0", category: "sast,dast" }),
    );
    expect(filterButton("Category").getAttribute("aria-expanded")).toBe("true");
    // Unchecking the last one is no filter.
    await user.keyboard(" {ArrowUp}{ArrowUp}{ArrowUp} ");
    expect(box("All").checked).toBe(true);
    expect(router.state.location.search).toBe("");
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("group", { name: "Category" })).toBeNull();
    expect(document.activeElement).toBe(category);
    // Leaving the list closes it too.
    await user.keyboard("{Enter}{Shift>}{Tab}{Tab}{/Shift}");
    expect(screen.queryByRole("group", { name: "Category" })).toBeNull();
    await user.click(category);
    await user.click(document.body);
    expect(screen.queryByRole("group", { name: "Category" })).toBeNull();
  });

  it("starts with Open and Confirmed checked, and shows every status with none", async () => {
    const { api, router, user } = setup(project(), [scan()], { "": [vulnerability()] });
    await screen.findByRole("table");
    expect(screen.getByRole("button", { name: "Status Open, Confirmed" })).toBeTruthy();
    await check(user, "Status", "Fixed");
    expect(router.state.location.search).toBe("?status=open&status=confirmed&status=fixed");
    expect(
      await screen.findByText(/ · Open \+ Confirmed \+ Fixed · most severe first$/),
    ).toBeTruthy();
    await check(user, "Status", "Fixed");
    expect(router.state.location.search).toBe("");
    await check(user, "Status", "Open", "Confirmed");
    expect(router.state.location.search).toBe("?status=all");
    expect(screen.getByRole("button", { name: "Status All" })).toBeTruthy();
    expect(await screen.findByText(/ · All statuses · most severe first$/)).toBeTruthy();
    expect(queries(api).at(-1)?.status).toBe("open,confirmed,false-positive,accepted-risk,fixed");
  });

  it("says how many are chosen when their names do not fit", async () => {
    const width = vi.spyOn(HTMLElement.prototype, "offsetWidth", "get").mockReturnValue(200);
    const room = vi.spyOn(Element.prototype, "clientWidth", "get").mockReturnValue(100);
    try {
      setup(
        project(),
        [scan()],
        { "": [vulnerability()] },
        { path: "/projects/acme-webshop/findings?severity=high&severity=low&tool=opengrep" },
      );
      await screen.findByRole("table");
      expect(screen.getByRole("button", { name: "Severity 2 selected" })).toBeTruthy();
      // One name is cut instead.
      expect(screen.getByRole("button", { name: "Tool Opengrep" })).toBeTruthy();
    } finally {
      width.mockRestore();
      room.mockRestore();
    }
  });

  it("takes 50 CWEs at most", async () => {
    const chosen = Array.from({ length: 50 }, (_, i) => `cwe=${i + 100}`).join("&");
    const { user } = setup(
      project(),
      [scan()],
      { "": [vulnerability()] },
      { path: `/projects/acme-webshop/findings?${chosen}` },
    );
    await screen.findByRole("table");
    await user.click(filterButton("CWE"));
    const box = (name: string) => screen.getByRole<HTMLInputElement>("checkbox", { name });
    expect(screen.getByText("At most 50 at a time.")).toBeTruthy();
    expect([box("CWE-89").disabled, box("CWE-100").disabled]).toEqual([true, false]);
    // CWE-100 goes away with its check, because no vulnerability has it: the
    // keyboard stays in the list.
    await user.click(box("CWE-100"));
    expect(box("CWE-89").disabled).toBe(false);
    expect(screen.queryByRole("checkbox", { name: "CWE-100" })).toBeNull();
    expect(document.activeElement).toBe(screen.getByRole("group", { name: "CWE" }));
  });

  it("opens a filtered list from its URL and ignores values that are not valid", async () => {
    const { api, user } = setup(
      project(),
      [scan()],
      { "": [vulnerability()] },
      {
        path:
          "/projects/acme-webshop/findings?q=%20sql%00%20&status=fixed&cwe=79&severity=info&tool=nuclei" +
          "&cvss=1&owasp=A11&category=toString&new=1&page=-2",
      },
    );
    await screen.findByRole("table");
    expect(queries(api)).toEqual([{ offset: "0", q: "sql", status: "fixed", cwe: "79" }]);
    expect((screen.getByRole("searchbox") as HTMLInputElement).value).toBe("sql");
    // Offered although no vulnerability has it now.
    await user.click(filterButton("CWE"));
    const cwe = within(screen.getByRole("group", { name: "CWE" }));
    expect(cwe.getAllByRole("checkbox").map((x) => x.parentElement?.textContent)).toEqual([
      "All",
      "CWE-79",
      "CWE-89",
    ]);
    expect(
      screen.getByText("Showing 1–1 of 1 vulnerabilities · Fixed · most severe first"),
    ).toBeTruthy();
  });

  it("shows the last page when the list has fewer than the URL says", async () => {
    const many = Array.from({ length: 74 }, (_, i) => vulnerability({ title: `Finding ${i + 1}` }));
    const { router } = setup(
      project(),
      [scan()],
      { "": many },
      { path: "/projects/acme-webshop/findings?severity=critical&page=9" },
    );
    expect(await screen.findByRole("link", { name: "Finding 74" })).toBeTruthy();
    expect(router.state.location.search).toBe("?severity=critical&page=2");
    expect(screen.getByText(/^Showing 51–74 of 74 /)).toBeTruthy();
  });

  it("searches when typing stops, without filling the history", async () => {
    const { api, router, user } = setup(project(), [scan()], { "": [vulnerability()] });
    await screen.findByRole("table");
    const box = screen.getByRole("searchbox", { name: /Search title/ }) as HTMLInputElement;
    await user.type(box, "50% a&b ");
    await waitFor(() => expect(queries(api)).toHaveLength(2));
    expect(queries(api)[1]).toEqual({ offset: "0", q: "50% a&b" });
    expect(box.value).toBe("50% a&b ");
    expect(router.state.historyAction).toBe("REPLACE");
    // Choosing a filter while a search waits keeps both.
    await user.type(box, "c");
    await check(user, "Severity", "High");
    await waitFor(() =>
      expect(queries(api).at(-1)).toEqual({ offset: "0", q: "50% a&b c", severity: "high" }),
    );
  });

  it("offers to clear the filters when nothing matches", async () => {
    const { router, user } = setup(
      project(),
      [scan()],
      { "": [] },
      { path: "/projects/acme-webshop/findings?q=nothing&severity=low" },
    );
    expect(await screen.findByText("No vulnerabilities match these filters")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(router.state.location.search).toBe("");
    await waitFor(() => expect((screen.getByRole("searchbox") as HTMLInputElement).value).toBe(""));
    expect(await screen.findByText("No open findings")).toBeTruthy();
  });
});
