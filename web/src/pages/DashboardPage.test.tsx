import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { setSession } from "../api/client.ts";
import type { Dashboard } from "../features/dashboard/api.ts";
import { SCANS_KEY } from "../features/scans/api.ts";
import type { Scan } from "../features/scans/format.ts";
import { fakeApi } from "../test/fakeApi.ts";
import { project, PROJECT_ID, regularUser } from "../test/projects.ts";
import { renderApp } from "../test/render.tsx";
import { job, scan } from "../test/scans.ts";

afterEach(() => {
  setSession(null);
  vi.unstubAllGlobals();
});

const shop = project();
const COUNTS: Dashboard = {
  projects: 2,
  has_finished_scan: true,
  severities: { critical: 1200, high: 3, medium: 2, low: 1, none: 0 },
  owasp: [
    { code: "A05", name: "Injection", count: 8 },
    { code: "A03", name: "Software Supply Chain Failures", count: 2 },
  ],
  modes: [
    { mode: "sast", count: 12 },
    { mode: "black_box", count: 3 },
  ],
  tools: [
    { tool: "opengrep", count: 9 },
    { tool: "trivy-sca", count: 3 },
  ],
  statuses: [
    { status: "open", count: 10 },
    { status: "confirmed", count: 5 },
    { status: "false-positive", count: 0 },
    { status: "accepted-risk", count: 1 },
    { status: "fixed", count: 4 },
  ],
};
const NOTHING: Dashboard = {
  projects: 1,
  has_finished_scan: false,
  severities: { critical: 0, high: 0, medium: 0, low: 0, none: 0 },
  owasp: [],
  modes: [],
  tools: [],
  statuses: COUNTS.statuses.map((x) => ({ ...x, count: 0 })),
};
const OVERVIEW = "/projects/acme-webshop/overview";

type Routes = Parameters<typeof fakeApi>[0];

function setup(
  path: string,
  {
    counts = () => COUNTS,
    scans = () => [scan()],
    projects = [shop],
    extra = {},
  }: {
    counts?: () => Dashboard;
    scans?: () => Scan[];
    projects?: ReturnType<typeof project>[];
    extra?: Routes;
  } = {},
) {
  const inProject = (s: Scan) => ({ ...s, project: { id: shop.id, name: shop.name } });
  const api = fakeApi({
    "GET /api/v1/auth/me": () => ({ status: 200, body: regularUser }),
    "GET /api/v1/projects": () => ({ status: 200, body: { projects } }),
    "GET /api/v1/dashboard": () => ({ status: 200, body: counts() }),
    [`GET /api/v1/projects/${PROJECT_ID}/dashboard`]: () => ({ status: 200, body: counts() }),
    "GET /api/v1/scans": () => ({
      status: 200,
      body: { scans: scans().map(inProject), total: 9, projects: 1, launchers: [] },
    }),
    [`GET /api/v1/projects/${PROJECT_ID}/scans`]: () => ({
      status: 200,
      body: { scans: scans(), total: 9, launchers: [] },
    }),
    ...extra,
  });
  return { api, ...renderApp(path), user: userEvent.setup() };
}

const region = async (name: string) => within(await screen.findByRole("region", { name }));
const links = (of: Awaited<ReturnType<typeof region>>) =>
  of.getAllByRole("link").map((l) => [l.textContent, l.getAttribute("href")]);

const OWASP = "Open vulnerabilities by OWASP Top 10:2025";
const STATUS = "By triage status · all vulnerabilities";

describe.each([
  { name: "Dashboard", path: "/dashboard", list: "/findings", scans: "/scans" },
  {
    name: "Overview",
    path: OVERVIEW,
    list: "/projects/acme-webshop/findings",
    scans: "/projects/acme-webshop/scans",
  },
])("$name", ({ path, list, scans }) => {
  it("links every count to the list of what it counts", async () => {
    setup(path);
    expect(links(await region(OWASP))).toEqual([
      ["A05 Injection 8", `${list}?owasp=A05`],
      ["A03 Software Supply Chain Failures 2", `${list}?owasp=A03`],
    ]);
    expect(links(await region(STATUS))).toEqual([
      ["Open 10", `${list}?status=open`],
      ["Confirmed 5", `${list}?status=confirmed`],
      ["Accepted risk 1", `${list}?status=accepted-risk`],
      ["False positive 0", `${list}?status=false-positive`],
      ["Fixed 4", `${list}?status=fixed`],
    ]);
    expect(links(await region("Open by tool"))[0]).toEqual(["Opengrep 9", `${list}?tool=opengrep`]);
    expect(links(await region("Open by scan mode"))).toEqual([
      ["SAST only 12", `${list}?mode=sast`],
      ["Black box 3", `${list}?mode=black_box`],
    ]);
    const cards = within(screen.getByLabelText("Open vulnerabilities by severity"));
    expect(cards.getByRole("link", { name: "Critical: 1,200" }).getAttribute("href")).toBe(
      `${list}?severity=critical`,
    );
    expect(cards.getAllByRole("link").map((l) => l.textContent)).toEqual([
      "1,200",
      "3",
      "2",
      "1",
      "0",
    ]);
  });

  it("says that one found in two modes counts in both", async () => {
    const modes: Dashboard["modes"] = [
      { mode: "black_box", count: 800 },
      { mode: "gray_box", count: 900 },
    ];
    setup(path, { counts: () => ({ ...COUNTS, modes }) });
    const panel = await region("Open by scan mode");
    expect(links(panel)[1]).toEqual(["Gray box 900", `${list}?mode=gray_box`]);
    expect(
      panel.getByText(/The bars do not add up to the 1,206 open vulnerabilities/),
    ).toBeTruthy();
  });

  it("asks for the 5 newest scans and links to all", async () => {
    const { api } = setup(path);
    const recent = await region("Recent scans");
    expect(recent.getByRole("link", { name: "All scans" }).getAttribute("href")).toBe(scans);
    expect(recent.getByRole("link", { name: "#13" })).toBeTruthy();
    expect(api.calls.filter((c) => c.path.endsWith("/scans")).map((c) => c.search)).toEqual([
      "?limit=5&offset=0",
    ]);
    // Counted once: it waits for the scans.
    expect(api.calls.filter((c) => c.path.endsWith("/dashboard"))).toHaveLength(1);
  });

  it("counts again when a scan finishes", async () => {
    let done = false;
    const { qc } = setup(path, {
      scans: () => [
        done
          ? scan()
          : scan({
              status: "running",
              finished_at: undefined,
              jobs: [job({ status: "running", findings: undefined, finished_at: undefined })],
            }),
      ],
      counts: () => (done ? COUNTS : NOTHING),
    });
    expect(await screen.findByText("Nothing to show yet")).toBeTruthy();
    // What is running is still shown, and nothing else.
    expect((await region("Recent scans")).getByText("Running")).toBeTruthy();
    expect(screen.getAllByRole("region")).toHaveLength(1);
    done = true;
    await qc.invalidateQueries({ queryKey: SCANS_KEY });
    expect(await screen.findByRole("region", { name: OWASP })).toBeTruthy();
    expect(screen.queryByText("Nothing to show yet")).toBeNull();
  });

  it("keeps counting while listed scans wait for older ones", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      let older = false;
      setup(path, {
        scans: () => [scan({ status: "queued", jobs: [], started_at: undefined })],
        counts: () => (older ? COUNTS : NOTHING),
      });
      expect(await screen.findByText("Nothing to show yet")).toBeTruthy();
      older = true;
      await vi.advanceTimersByTimeAsync(6000);
      expect(await screen.findByRole("region", { name: OWASP })).toBeTruthy();
    } finally {
      vi.useRealTimers();
    }
  });

  it("offers the projects while there are no scans", async () => {
    const { user, router } = setup(path, { scans: () => [], counts: () => NOTHING });
    expect(await screen.findByText("Charts appear after the first scan finishes.")).toBeTruthy();
    expect(screen.queryByRole("region")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Go to projects" }));
    expect(router.state.location.pathname).toBe("/projects");
  });

  it("shows zeros when finished scans found nothing", async () => {
    setup(path, { counts: () => ({ ...NOTHING, has_finished_scan: true }) });
    expect((await region(OWASP)).getByText("Nothing open")).toBeTruthy();
    expect((await region("Open by tool")).getByText("Nothing open")).toBeTruthy();
    expect((await region("Open by scan mode")).getByText("Nothing open")).toBeTruthy();
    expect((await region(STATUS)).getAllByText("0")).toHaveLength(5);
    expect(screen.getByRole("link", { name: "None: 0" })).toBeTruthy();
  });

  it("does not say that nothing is open when only the category is missing", async () => {
    setup(path, { counts: () => ({ ...COUNTS, owasp: [] }) });
    expect((await region(OWASP)).getByText("None of the open ones has a category")).toBeTruthy();
  });

  it("says what could not be loaded", async () => {
    const failed = () => ({ status: 500, body: { error: "x" } });
    const { unmount } = setup(path, {
      extra: {
        "GET /api/v1/dashboard": failed,
        [`GET /api/v1/projects/${PROJECT_ID}/dashboard`]: failed,
      },
    });
    expect(
      await screen.findByText("The figures could not be loaded. Reload the page to try again."),
    ).toBeTruthy();
    expect((await region("Recent scans")).getByRole("link", { name: "#13" })).toBeTruthy();
    unmount();
    // The counts are still shown without the scans.
    setup(path, {
      extra: {
        "GET /api/v1/scans": failed,
        [`GET /api/v1/projects/${PROJECT_ID}/scans`]: failed,
      },
    });
    expect(
      (await region("Recent scans")).getByText(
        "The scans could not be loaded. Reload the page to try again.",
      ),
    ).toBeTruthy();
    expect(screen.getByRole("region", { name: OWASP })).toBeTruthy();
  });
});

describe("DashboardPage", () => {
  it("is first in the sidebar and names the projects it covers", async () => {
    setup("/dashboard");
    expect(await screen.findByText("Open vulnerabilities by severity · 2 projects")).toBeTruthy();
    const nav = within(screen.getByRole("navigation", { name: "Main" })).getAllByRole("link");
    expect(nav.map((l) => l.textContent)).toEqual(["Dashboard", "Projects", "Scans", "Findings"]);
    expect(nav[0]?.getAttribute("aria-current")).toBe("page");
    expect((await region("Recent scans")).getByRole("link", { name: "acme-webshop" })).toBeTruthy();
  });

  it("lists the 5 projects with the newest scans, those without scans last", async () => {
    const at = (name: string, created_at?: string) =>
      project({
        id: `7a1c2b1e-0000-4000-8000-${name.length}`,
        name,
        ...(created_at && {
          last_scan: {
            id: "5c1c2b1e-0000-4000-8000-0000000000c1",
            number: 1,
            mode: "sast",
            status: "done",
            created_at,
          },
        }),
      });
    const { api } = setup("/dashboard", {
      projects: [
        at("a"),
        at("bb", "2026-12-01T10:00:00Z"),
        at("ccc"),
        at("dddd", "2026-12-20T10:00:00.5Z"),
        at("eeeee", "2026-12-20T10:00:00Z"),
        at("ffffff", "2026-12-10T10:00:00Z"),
      ],
    });
    const list = await region("Projects");
    expect(
      list.getAllByRole("rowheader").map((r) => within(r).getByRole("link").textContent),
    ).toEqual(["dddd", "eeeee", "ffffff", "bb", "a"]);
    expect(list.getByRole("link", { name: "All projects" }).getAttribute("href")).toBe("/projects");
    expect(api.calls.filter((c) => c.path === "/api/v1/projects").map((c) => c.search)).toEqual([
      "?status=active",
    ]);
  });
});

describe("DashboardPage projects", () => {
  it("lists them again when another scan is launched", async () => {
    let launched = false;
    const { api, qc } = setup("/dashboard", {
      scans: () => [
        ...(launched
          ? [scan({ id: "5c1c2b1e-0000-4000-8000-0000000000c8", number: 14, status: "queued" })]
          : []),
        scan(),
      ],
    });
    await region("Projects");
    const asked = () => api.calls.filter((c) => c.path === "/api/v1/projects").length;
    const before = asked();
    launched = true;
    await qc.invalidateQueries({ queryKey: SCANS_KEY });
    await screen.findByRole("link", { name: "#14" });
    await waitFor(() => expect(asked()).toBeGreaterThan(before));
  });
});

describe("OverviewPage", () => {
  it("is the first tab, without the project's column nor the projects", async () => {
    setup(OVERVIEW);
    const recent = await region("Recent scans");
    const tabs = within(screen.getByRole("navigation", { name: "Project sections" }));
    expect(tabs.getAllByRole("link")[0]?.getAttribute("aria-current")).toBe("page");
    expect(tabs.getAllByRole("link")[0]?.textContent).toBe("Overview");
    expect(recent.queryByRole("columnheader", { name: "Project" })).toBeNull();
    expect(screen.getByText("Open vulnerabilities by severity")).toBeTruthy();
    expect(screen.queryByRole("region", { name: "Projects" })).toBeNull();
    await waitFor(() =>
      expect(screen.getByRole("navigation", { name: "Breadcrumb" }).textContent).toBe(
        "Projects / acme-webshop / Overview",
      ),
    );
  });
});
