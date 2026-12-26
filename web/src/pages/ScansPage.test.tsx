import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { setSession } from "../api/client.ts";
import type { Project } from "../features/projects/format.ts";
import type { Scan } from "../features/scans/format.ts";
import { adminUser, fakeApi } from "../test/fakeApi.ts";
import { check, filterButton } from "../test/filters.ts";
import { project, PROJECT_ID, regularUser, stubDialogs } from "../test/projects.ts";
import { renderApp } from "../test/render.tsx";
import { grayScan, job, projectCode, scan, SCAN_ID, whiteScan } from "../test/scans.ts";

stubDialogs();

afterEach(() => {
  setSession(null);
  vi.unstubAllGlobals();
});

const launchers = [
  { id: "6f1c2b1e-0000-4000-8000-000000000002", username: "jdoe" },
  { id: "6f1c2b1e-0000-4000-8000-000000000003", username: "srivera" },
];
const base = `/api/v1/projects/${PROJECT_ID}`;

const running = scan({
  id: "5c1c2b1e-0000-4000-8000-0000000000c4",
  number: 14,
  status: "running",
  finished_at: undefined,
  jobs: [job({ status: "running", findings: undefined, files: undefined })],
});
const done = scan();
const failed = scan({
  id: "5c1c2b1e-0000-4000-8000-0000000000c2",
  number: 12,
  status: "failed",
  fail_reason: "tool_failed",
  upload: {
    id: "4b1c2b1e-0000-4000-8000-0000000000b2",
    file_name: "very-long-name-of-a-release.tar.gz",
  },
  jobs: [job({ status: "failed", fail_reason: "timeout", findings: undefined })],
});

function setup(
  p: Project,
  { scans = [running, done, failed], total, me = regularUser, search = "", extra = {} } = {} as {
    scans?: Scan[];
    total?: number;
    me?: typeof adminUser;
    search?: string;
    extra?: Parameters<typeof fakeApi>[0];
  },
) {
  const api = fakeApi({
    "GET /api/v1/auth/me": () => ({ status: 200, body: me }),
    "GET /api/v1/projects": (req) => {
      const name = new URL(req.url).searchParams.get("name");
      return { status: 200, body: { projects: name === p.name ? [p] : [] } };
    },
    [`GET ${base}/scans`]: () => ({
      status: 200,
      body: { scans, total: total ?? scans.length, launchers },
    }),
    [`GET ${base}/code`]: () => ({ status: 200, body: projectCode() }),
    ...extra,
  });
  const app = renderApp(`/projects/${p.name}/scans${search}`);
  return { api, ...app, user: userEvent.setup() };
}

const rowOf = async (label: string) =>
  within((await screen.findByRole("link", { name: label })).closest("tr") as HTMLElement);

describe("ScansPage", () => {
  it("lists the scans with status, tools, input, launcher, timing and findings", async () => {
    setup(project());
    const tabs = await screen.findByRole("navigation", { name: "Project sections" });
    await waitFor(() =>
      expect(within(tabs).getByRole("link", { name: "Scans" }).getAttribute("aria-current")).toBe(
        "page",
      ),
    );
    expect(screen.getByRole("navigation", { name: "Breadcrumb" }).textContent).toBe(
      "Projects / acme-webshop / Scans",
    );

    const r = await rowOf("#14");
    expect(r.getByText("Running")).toBeTruthy();
    expect(r.getByText("running")).toBeTruthy();
    expect(r.getByText("—")).toBeTruthy(); // no findings while running
    expect(r.getByText("SAST only")).toBeTruthy();
    expect(r.getByText("Opengrep")).toBeTruthy();
    expect(r.getByText("jdoe")).toBeTruthy();

    const d = await rowOf("#13");
    expect(d.getByText("Done")).toBeTruthy();
    expect(d.getByText("19 Dec 2026, 18:02")).toBeTruthy();
    expect(d.getByText("6 min")).toBeTruthy();
    expect(d.getByText("52")).toBeTruthy();
    expect((await rowOf("#13")).getByRole("link", { name: "#13" }).getAttribute("href")).toBe(
      `/projects/acme-webshop/scans/${SCAN_ID}`,
    );

    const f = await rowOf("#12");
    expect(f.getByText("Failed")).toBeTruthy();
    expect(f.getByText("Tool failed")).toBeTruthy();
    expect(f.getByTitle("very-long-name-of-a-release.tar.gz")).toBeTruthy();

    expect(screen.getByText("Showing 1–3 of 3 scans · newest first")).toBeTruthy();
    // No actions column on active projects: cancel lives on the detail page.
    expect(screen.queryByRole("button", { name: "Cancel scan" })).toBeNull();
  });

  it("shows both inputs of a white box scan, and its test user", async () => {
    setup(project(), { scans: [whiteScan({ number: 28, test_user: grayScan().test_user })] });
    const r = await rowOf("#28");
    expect(r.getByText("White box")).toBeTruthy();
    expect(r.getByTitle("acme-webshop-src.zip")).toBeTruthy();
    expect(r.getByTitle("staging.example.com")).toBeTruthy();
    expect(r.getByText("as Customer")).toBeTruthy();
    expect(r.getByText("ZAP")).toBeTruthy();
    expect(r.getByText("+1")).toBeTruthy();
  });

  it("shows New scan to Analysts and above, and the first-scan text to Viewers", async () => {
    setup(project({ my_role: "analyst" }), { scans: [] });
    expect(await screen.findByText("Upload source code to run the first scan.")).toBeTruthy();
    expect(screen.getAllByRole("button", { name: "New scan" })).toHaveLength(2);
    // The uploaded-code bar is for Managers.
    expect(screen.queryByText(/Uploaded code/)).toBeNull();
  });

  it("gives Viewers no New scan button", async () => {
    setup(project({ my_role: "viewer" }), { scans: [] });
    expect(
      await screen.findByText("A Manager or Analyst of this project can run the first scan."),
    ).toBeTruthy();
    expect(screen.queryByRole("button", { name: "New scan" })).toBeNull();
  });

  it("opens New scan from the header", async () => {
    const { user, router } = setup(project());
    await user.click(await screen.findByRole("button", { name: "New scan" }));
    expect(router.state.location.pathname).toBe("/projects/acme-webshop/scans/new");
  });

  it("deletes uploaded code and reports what was kept", async () => {
    let code = projectCode();
    const { user, api } = setup(project(), {
      extra: {
        [`GET ${base}/code`]: () => ({ status: 200, body: code }),
        [`DELETE ${base}/uploads`]: () => {
          code = projectCode({ archives: 1, bytes: 300 << 20 });
          return { status: 200, body: { deleted: 4, in_use: 1 } };
        },
      },
    });
    expect(
      await screen.findByText("Uploaded code: 6 archives · 1.4 GB · kept 30 days after each scan"),
    ).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Delete uploaded code…" }));
    const dialog = screen.getByRole("dialog", { name: "Delete uploaded code?" });
    expect(within(dialog).getByText("Findings, scans and reports are kept.")).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: "Delete code" }));
    expect(
      await screen.findByText(
        "Deleted the code of 4 uploads. 1 upload is in use by a queued or running scan and was kept.",
      ),
    ).toBeTruthy();
    expect(api.calls.some((c) => c.method === "DELETE" && c.path === `${base}/uploads`)).toBe(true);
    expect(
      await screen.findByText("Uploaded code: 1 archive · 300 MB · kept 30 days after each scan"),
    ).toBeTruthy();
  });

  it("disables deletion when there is no uploaded code", async () => {
    setup(project(), {
      extra: {
        [`GET ${base}/code`]: () => ({ status: 200, body: projectCode({ archives: 0, bytes: 0 }) }),
      },
    });
    expect(await screen.findByText("No uploaded code")).toBeTruthy();
    expect(
      (screen.getByRole("button", { name: "Delete uploaded code…" }) as HTMLButtonElement).disabled,
    ).toBe(true);
  });

  it("on archived projects, keeps cancel and code deletion but not New scan", async () => {
    const { user, api } = setup(project({ archived_at: "2026-12-20T10:00:00Z" }), {
      extra: {
        [`POST ${base}/scans/${running.id}/cancel`]: () => ({
          status: 200,
          body: { ...running, status: "cancelled" },
        }),
      },
    });
    expect(await screen.findByText("This project is archived and read-only.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "New scan" })).toBeNull();
    expect(await screen.findByRole("button", { name: "Delete uploaded code…" })).toBeTruthy();
    const r = await rowOf("#14");
    expect((await rowOf("#13")).queryByRole("button", { name: "Cancel scan" })).toBeNull();
    await user.click(r.getByRole("button", { name: "Cancel scan" }));
    const dialog = screen.getByRole("dialog", { name: "Cancel scan #14?" });
    await user.click(within(dialog).getByRole("button", { name: "Cancel scan" }));
    await waitFor(() =>
      expect(api.calls.some((c) => c.path === `${base}/scans/${running.id}/cancel`)).toBe(true),
    );
  });

  it("pages through the scans 50 at a time", async () => {
    const offsets: (string | null)[] = [];
    const { user } = setup(project(), {
      extra: {
        [`GET ${base}/scans`]: (req) => {
          const q = new URL(req.url).searchParams;
          offsets.push(q.get("offset"));
          expect(q.get("limit")).toBe("50");
          return { status: 200, body: { scans: [done], total: 51, launchers } };
        },
      },
    });
    expect(await screen.findByText("Showing 1–1 of 51 scans · newest first")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(await screen.findByText("Showing 51–51 of 51 scans · newest first")).toBeTruthy();
    expect(offsets).toEqual(["0", "50"]);
    expect((screen.getByRole("button", { name: "Next" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("filters by status and launcher, and keeps them in the URL", async () => {
    const asked: string[] = [];
    const { user, router } = setup(project(), {
      search: "?page=2&status=nope",
      extra: {
        [`GET ${base}/scans`]: (req) => {
          const q = new URL(req.url).searchParams;
          asked.push(decodeURIComponent(q.toString()));
          const none = q.has("launched_by");
          return {
            status: 200,
            body: { scans: none ? [] : [done], total: none ? 0 : 51, launchers },
          };
        },
      },
    });
    await screen.findByText("Showing 51–51 of 51 scans · newest first");
    await check(user, "Status", "Done", "Failed");
    await waitFor(() => expect(router.state.location.search).toBe("?status=done&status=failed"));
    expect(filterButton("Status").textContent).toContain("Done, Failed");
    const by = screen.getByRole("combobox", { name: "Launched by" }) as HTMLSelectElement;
    expect([...by.options].map((o) => o.textContent)).toEqual(["Anyone", "jdoe", "srivera"]);
    await user.selectOptions(by, "srivera");
    expect(await screen.findByText("No scans match these filters")).toBeTruthy();
    expect(asked.at(-1)).toBe(
      `limit=50&offset=0&status=done&status=failed&launched_by=${launchers[1]?.id}`,
    );
    // The filters stay in reach.
    expect(filterButton("Status")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(await screen.findByText("Showing 1–1 of 51 scans · newest first")).toBeTruthy();
    expect(router.state.location.search).toBe("");
  });

  it("has no filters while the project has no scans", async () => {
    setup(project(), { scans: [] });
    expect(await screen.findByText("No scans yet")).toBeTruthy();
    expect(screen.queryByRole("combobox", { name: "Launched by" })).toBeNull();
  });
});
