import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { setSession } from "../api/client.ts";
import type { Finding } from "../features/findings/format.ts";
import type { Project } from "../features/projects/format.ts";
import type { Scan } from "../features/scans/format.ts";
import { adminUser, fakeApi } from "../test/fakeApi.ts";
import { dependencyFinding, finding, secretFinding } from "../test/findings.ts";
import { project, PROJECT_ID, regularUser } from "../test/projects.ts";
import { renderApp } from "../test/render.tsx";
import { job, scaJob, scan, SCAN_ID, secretsJob } from "../test/scans.ts";

afterEach(() => {
  setSession(null);
  vi.unstubAllGlobals();
});

const base = `/api/v1/projects/${PROJECT_ID}`;
const id = (n: number) => `5c1c2b1e-0000-4000-8000-${String(n).padStart(12, "0")}`;

function setup(
  p: Project,
  scans: Scan[],
  findings: Record<string, Finding[]> = {},
  { me = regularUser, path = `/projects/${p.name}`, total, extra = {} } = {} as {
    me?: typeof adminUser;
    path?: string;
    total?: number;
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
    routes[`GET ${base}/scans/${s.id}/findings`] = (req) => {
      const all = findings[s.id] ?? [];
      const offset = Number(new URL(req.url).searchParams.get("offset") ?? 0);
      return {
        status: 200,
        body: { findings: all.slice(offset, offset + 50), total: total ?? all.length },
      };
    };
  }
  const api = fakeApi({ ...routes, ...extra });
  const app = renderApp(path);
  return { api, ...app, user: userEvent.setup() };
}

const findingCalls = (api: ReturnType<typeof fakeApi>) =>
  api.calls.filter((c) => c.path.endsWith("/findings")).map((c) => c.path.split("/")[6]);

describe("FindingsPage", () => {
  it("is the landing tab and lists the newest finished scan's findings", async () => {
    const sqli = finding();
    const xss = finding({
      title: "Reflected XSS in search",
      severity: "medium",
      confidence: "medium",
      cwe: [79, 80],
      owasp: undefined,
      cvss: {
        v3_1: { vector: "CVSS:3.1/AV:N", score: 6.1, estimated: false },
        v4_0: { vector: "CVSS:4.0/AV:N", score: 5.0, estimated: false },
      },
      location: { ...sqli.location, file: "src/views/search/results.js", start_line: 7 },
    });
    const { router } = setup(project(), [scan()], { [SCAN_ID]: [sqli, xss] });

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
      "Confidence",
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
    expect(first?.getByText("High")).toBeTruthy();
    expect(second?.getByText("CWE-79, CWE-80")).toBeTruthy();
    expect(second?.getByText("Not mapped")).toBeTruthy();
    expect(second?.getByText("5.0")).toBeTruthy();

    const select = screen.getByRole("combobox", { name: "Scan" }) as HTMLSelectElement;
    expect(select.selectedOptions[0]?.textContent).toBe("Scan #13 · 19 Dec 2026, 18:01 · Done");
    expect(screen.getByRole("link", { name: "Scan details" }).getAttribute("href")).toBe(
      `/projects/acme-webshop/scans/${SCAN_ID}`,
    );
    expect(
      screen.getByText("Showing 1–2 of 2 findings · scan #13 · 19 Dec 2026, 18:01"),
    ).toBeTruthy();
  });

  it("shows dependencies and secrets with their category and location", async () => {
    setup(project(), [scan()], { [SCAN_ID]: [secretFinding(), dependencyFinding()] });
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
    setup(project({ cvss_version: "3.1" }), [scan()], { [SCAN_ID]: [dependencyFinding()] });
    const table = within(await screen.findByRole("table"));
    expect(table.getByText("7.4")).toBeTruthy();
    expect(table.queryByText("est.")).toBeNull();
  });

  it("shows scores in the project's CVSS version", async () => {
    setup(project({ cvss_version: "3.1" }), [scan()], { [SCAN_ID]: [finding()] });
    const table = within(await screen.findByRole("table"));
    expect(table.getByRole("columnheader", { name: "CVSS 3.1" })).toBeTruthy();
    expect(table.getByText("9.8")).toBeTruthy();
  });

  it("skips running scans by default and says a newer one is running", async () => {
    const running = scan({
      id: id(14),
      number: 14,
      status: "running",
      finished_at: undefined,
      jobs: [job({ status: "running", findings: undefined, files: undefined })],
    });
    const { api } = setup(project(), [running, scan()], { [SCAN_ID]: [finding()] });
    await screen.findByRole("table");
    const notice = screen.getByText(/Scan #14 is running/).closest("[role=status]") as HTMLElement;
    expect(notice.textContent).toBe("Scan #14 is running. Showing scan #13. View progress");
    expect(within(notice).getByRole("link", { name: "View progress" }).getAttribute("href")).toBe(
      `/projects/acme-webshop/scans/${id(14)}`,
    );
    // The running scan is not offered: it has no findings yet.
    const options = within(screen.getByRole("combobox", { name: "Scan" })).getAllByRole("option");
    expect(options.map((o) => o.textContent)).toEqual(["Scan #13 · 19 Dec 2026, 18:01 · Done"]);
    expect(findingCalls(api)).toEqual([SCAN_ID]);
  });

  it("follows ?scan= and the selector", async () => {
    const older = scan({ id: id(12), number: 12, created_at: "2026-12-18T10:41:00Z" });
    const { api, router, user } = setup(
      project(),
      [scan(), older],
      { [SCAN_ID]: [finding()], [id(12)]: [finding({ title: "Older finding", scan_id: id(12) })] },
      { path: `/projects/acme-webshop/findings?scan=${id(12)}` },
    );
    expect(await screen.findByRole("link", { name: "Older finding" })).toBeTruthy();
    await user.selectOptions(screen.getByRole("combobox", { name: "Scan" }), SCAN_ID);
    expect(
      await screen.findByRole("link", { name: "SQL injection in product sort parameter" }),
    ).toBeTruthy();
    expect(router.state.location.search).toBe(`?scan=${SCAN_ID}`);
    expect(screen.queryByRole("link", { name: "Older finding" })).toBeNull();
    expect(findingCalls(api)).toEqual([id(12), SCAN_ID]);
  });

  it("loads a linked scan older than the newest page", async () => {
    const old = scan({ id: id(3), number: 3, created_at: "2026-11-02T09:00:00Z" });
    setup(
      project(),
      [scan()],
      { [SCAN_ID]: [finding()] },
      {
        path: `/projects/acme-webshop/findings?scan=${id(3)}`,
        extra: {
          [`GET ${base}/scans/${id(3)}`]: () => ({ status: 200, body: old }),
          [`GET ${base}/scans/${id(3)}/findings`]: () => ({
            status: 200,
            body: { findings: [finding({ title: "Old finding", scan_id: id(3) })], total: 1 },
          }),
        },
      },
    );
    expect(await screen.findByRole("link", { name: "Old finding" })).toBeTruthy();
    const options = within(screen.getByRole("combobox", { name: "Scan" })).getAllByRole("option");
    expect(options.map((o) => o.textContent)).toEqual([
      "Scan #3 · 02 Nov 2026, 09:00 · Done",
      "Scan #13 · 19 Dec 2026, 18:01 · Done",
    ]);
  });

  it("does not show another scan when the linked one is missing", async () => {
    const { api, router, user } = setup(
      project(),
      [scan()],
      { [SCAN_ID]: [finding()] },
      {
        path: `/projects/acme-webshop/findings?scan=${id(99)}`,
      },
    );
    expect(
      await screen.findByText(/This scan does not exist, or you do not have access to it./),
    ).toBeTruthy();
    expect(screen.queryByRole("table")).toBeNull();
    expect(findingCalls(api)).toEqual([]);
    await user.click(screen.getByRole("link", { name: "Show the latest scan" }));
    expect(router.state.location.search).toBe("");
    expect(await screen.findByRole("table")).toBeTruthy();
  });

  it("pages through 50 findings at a time", async () => {
    const many = Array.from({ length: 74 }, (_, i) => finding({ title: `Finding ${i + 1}` }));
    const { api, user } = setup(project(), [scan()], { [SCAN_ID]: many });
    expect(
      await screen.findByText("Showing 1–50 of 74 findings · scan #13 · 19 Dec 2026, 18:01"),
    ).toBeTruthy();
    expect(screen.getByRole("button", { name: "Previous" }).hasAttribute("disabled")).toBe(true);
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(
      await screen.findByText("Showing 51–74 of 74 findings · scan #13 · 19 Dec 2026, 18:01"),
    ).toBeTruthy();
    expect(screen.getByRole("link", { name: "Finding 51" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Next" }).hasAttribute("disabled")).toBe(true);
    expect(findingCalls(api)).toEqual([SCAN_ID, SCAN_ID]);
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
    expect(findingCalls(api)).toEqual([]);
  });

  it("says what a finished scan without findings scanned", async () => {
    setup(project(), [scan()], { [SCAN_ID]: [] });
    expect(await screen.findByText("No findings in scan #13")).toBeTruthy();
    expect(
      screen.getByText("Opengrep scanned 4,180 files and found nothing. 31 files were skipped."),
    ).toBeTruthy();
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("counts only the files of the tools that report them", async () => {
    const all = scan({ jobs: [job(), scaJob(), secretsJob()] });
    const { unmount } = setup(project(), [all], { [SCAN_ID]: [] });
    expect(
      await screen.findByText(
        "Opengrep and Trivy scanned 4,180 files and found nothing. 31 files were skipped.",
      ),
    ).toBeTruthy();
    unmount();
    vi.unstubAllGlobals();
    setup(project(), [scan({ jobs: [scaJob(), secretsJob()] })], { [SCAN_ID]: [] });
    expect(await screen.findByText("Trivy found nothing.")).toBeTruthy();
  });

  it("explains a failed scan's partial findings", async () => {
    const failed = scan({
      status: "failed",
      fail_reason: "tool_failed",
      jobs: [
        job({ status: "failed", fail_reason: "timeout", findings: undefined, files: undefined }),
      ],
    });
    setup(project(), [failed], { [SCAN_ID]: [] });
    const notice = await screen.findByText(/Scan #13 failed/);
    expect(notice.closest("[role=status]")?.textContent).toBe(
      "Scan #13 failed: Opengrep timed out. Showing findings from the tools that finished.",
    );
    expect(await screen.findByText("No findings in scan #13")).toBeTruthy();
  });

  it("explains a rejected upload", async () => {
    const rejected = scan({
      status: "failed",
      fail_reason: "upload_rejected",
      jobs: [job({ status: "cancelled", findings: undefined, files: undefined })],
    });
    setup(project(), [rejected], { [SCAN_ID]: [] });
    expect((await screen.findByText(/Scan #13 failed/)).closest("[role=status]")?.textContent).toBe(
      "Scan #13 failed: the upload was rejected. No tool ran.",
    );
  });

  it("explains a cancelled scan's partial findings", async () => {
    const cancelled = scan({
      id: id(20),
      status: "cancelled",
      cancelled_by: { id: adminUser.id, username: "jdoe" },
    });
    setup(project(), [cancelled], { [id(20)]: [finding()] });
    const status = await screen.findByText(/was cancelled/);
    expect(status.closest("[role=status]")?.textContent).toBe(
      "Scan #13 was cancelled. Showing findings from the tools that finished.",
    );
  });
});
