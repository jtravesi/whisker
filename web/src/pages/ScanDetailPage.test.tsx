import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { setSession } from "../api/client.ts";
import type { Project } from "../features/projects/format.ts";
import type { CodeUpload, Scan, ScanJob } from "../features/scans/format.ts";
import { adminUser, fakeApi } from "../test/fakeApi.ts";
import { vulnerabilityList } from "../test/findings.ts";
import { project, PROJECT_ID, regularUser, stubDialogs } from "../test/projects.ts";
import { renderApp } from "../test/render.tsx";
import {
  job,
  scaJob,
  scan,
  SCAN_ID,
  secretsJob,
  targetScan,
  upload,
  UPLOAD_ID,
} from "../test/scans.ts";

stubDialogs();

afterEach(() => {
  setSession(null);
  vi.unstubAllGlobals();
});

const base = `/api/v1/projects/${PROJECT_ID}`;

function setup(
  p: Project,
  s: Scan | null,
  { stored = upload(), me = regularUser, extra = {} } = {} as {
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
    [`GET ${base}/scans/${SCAN_ID}`]: () =>
      s ? { status: 200, body: s } : { status: 404, body: { error: "not found" } },
    [`GET ${base}/uploads/${UPLOAD_ID}`]: () => ({ status: 200, body: stored }),
    ...extra,
  });
  const app = renderApp(`/projects/${p.name}/scans/${SCAN_ID}`);
  return { api, ...app, user: userEvent.setup() };
}

const queuedZap = job({
  tool: "zap",
  status: "queued",
  findings: undefined,
  files: undefined,
  started_at: undefined,
  finished_at: undefined,
});

const card = async (tool: string) => within(await screen.findByRole("region", { name: tool }));

describe("ScanDetailPage", () => {
  it("shows a finished scan: header, facts and the job's counts", async () => {
    setup(project(), scan());
    expect(await screen.findByRole("heading", { name: "Scan #13" })).toBeTruthy();
    await waitFor(() =>
      expect(screen.getByRole("navigation", { name: "Breadcrumb" }).textContent).toBe(
        "Projects / acme-webshop / Scans / #13",
      ),
    );
    expect(screen.queryByRole("navigation", { name: "Project sections" })).toBeNull();
    const facts = (term: string) =>
      screen.getByText(term, { selector: "dt" }).nextElementSibling?.textContent;
    expect(facts("Mode")).toBe("SAST only");
    expect(facts("Input")).toBe("acme-webshop-src.zip");
    expect(facts("Launched by")).toContain("jdoe");
    expect(facts("Started")).toBe("19 Dec 2026, 18:02");
    expect(facts("Finished")).toBe("19 Dec 2026, 18:08");
    expect(facts("Duration")).toBe("6 min");

    const c = await card("Opengrep");
    expect(c.getByText("Code analysis")).toBeTruthy();
    expect(c.getByText("Done")).toBeTruthy();
    expect(c.getByText("52")).toBeTruthy();
    expect(c.getByText("4,180 files scanned · 31 skipped · 2 with errors")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Cancel scan" })).toBeNull();
  });

  it("shows a scan of a target, which has no upload", async () => {
    const { api } = setup(project(), targetScan({ status: "queued", jobs: [queuedZap] }));
    expect(await screen.findByText("Waiting for a free worker")).toBeTruthy();
    const facts = (term: string) =>
      screen.getByText(term, { selector: "dt" }).nextElementSibling?.textContent;
    expect(facts("Mode")).toBe("Black box");
    expect(facts("Input")).toBe("staging-shop");
    expect(api.calls.some((c) => c.path.includes("/uploads/"))).toBe(false);
  });

  it("says why a scan of a target failed, and when its results are partial", async () => {
    const failed = (fail_reason: ScanJob["fail_reason"], partial?: boolean) =>
      targetScan({
        status: "failed",
        fail_reason: "tool_failed",
        jobs: [job({ tool: "zap", status: "failed", fail_reason, partial, files: undefined })],
      });
    const first = setup(project(), failed("target_unreachable"));
    expect((await card("ZAP")).getByText("Target unreachable")).toBeTruthy();
    expect(screen.getByText(/ZAP found nothing because it did not finish/)).toBeTruthy();
    first.unmount();
    setup(project(), failed("timeout", true));
    expect((await card("ZAP")).getByText("Timeout")).toBeTruthy();
    expect(screen.getByText("Partial results.")).toBeTruthy();
    expect(screen.queryByText(/found nothing/)).toBeNull();
  });

  it("shows each tool's own counts", async () => {
    setup(project(), scan({ jobs: [job(), scaJob(), secretsJob()] }));
    const sca = await card("Trivy (dependencies)");
    expect(sca.getByRole("heading", { name: "Trivy" })).toBeTruthy();
    expect(sca.getByText("Dependencies")).toBeTruthy();
    expect(sca.getByText("From 3 lockfiles")).toBeTruthy();
    expect(sca.queryByText(/files scanned/)).toBeNull();
    const secrets = await card("Trivy (secrets)");
    expect(secrets.getByText("3")).toBeTruthy();
    expect(secrets.queryByText(/files scanned|lockfile/)).toBeNull();
  });

  it("tells the two Trivy tools apart when one fails", async () => {
    const failed = { status: "failed", fail_reason: "timeout", findings: undefined } as const;
    const partial = scan({
      status: "failed",
      fail_reason: "tool_failed",
      jobs: [job(), scaJob(), secretsJob(failed)],
    });
    const { unmount } = setup(project(), partial);
    const notice = async () =>
      (await screen.findByText(/did not finish/)).closest("[role=status]")?.textContent;
    expect(await notice()).toBe(
      "1 of 3 tools failed. Findings from Opengrep and Trivy (dependencies) are kept. Trivy (secrets) found nothing because it did not finish.",
    );
    unmount();
    vi.unstubAllGlobals();
    setup(project(), {
      ...partial,
      jobs: [job(), scaJob({ ...failed, manifests: undefined }), secretsJob(failed)],
    });
    expect(await notice()).toBe(
      "2 of 3 tools failed. Findings from Opengrep are kept. Trivy (dependencies) and Trivy (secrets) found nothing because they did not finish.",
    );
  });

  it("opens the scan's findings", async () => {
    const { router, user } = setup(project({ my_role: "viewer" }), scan(), {
      extra: {
        [`GET ${base}/scans`]: () => ({ status: 200, body: { scans: [scan()], total: 1 } }),
        [`GET ${base}/vulnerabilities`]: () => ({
          status: 200,
          body: vulnerabilityList([]),
        }),
      },
    });
    await user.click(await screen.findByRole("button", { name: "View findings" }));
    expect(router.state.location.pathname).toBe("/projects/acme-webshop/findings");
    expect(router.state.location.search).toBe(`?scan=${SCAN_ID}`);
    expect(await screen.findByText("No findings in scan #13")).toBeTruthy();
  });

  it("cancels a running scan after confirmation", async () => {
    const running = scan({
      status: "running",
      finished_at: undefined,
      jobs: [job({ status: "running", findings: undefined, files: undefined })],
    });
    const { user, api } = setup(project({ my_role: "analyst" }), running, {
      extra: {
        [`POST ${base}/scans/${SCAN_ID}/cancel`]: () => ({
          status: 200,
          body: { ...running, status: "cancelled" },
        }),
      },
    });
    const c = await card("Opengrep");
    expect(c.getByRole("progressbar", { name: "Running" })).toBeTruthy();
    expect(screen.getByText(/ so far$/)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Cancel scan" }));
    const dialog = screen.getByRole("dialog", { name: "Cancel scan #13?" });
    expect(
      within(dialog).getByText(
        "Running tools are stopped. Findings from tools that already finished are kept.",
      ),
    ).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: "Cancel scan" }));
    await waitFor(() =>
      expect(api.calls.some((x) => x.path === `${base}/scans/${SCAN_ID}/cancel`)).toBe(true),
    );
  });

  it("gives Viewers no Cancel scan", async () => {
    setup(project({ my_role: "viewer" }), scan({ status: "running", finished_at: undefined }));
    await screen.findByRole("heading", { name: "Scan #13" });
    expect(screen.queryByRole("button", { name: "Cancel scan" })).toBeNull();
  });

  it("tells whether a queued job waits for extraction or for a worker", async () => {
    const queued = scan({
      status: "queued",
      started_at: undefined,
      finished_at: undefined,
      jobs: [
        job({ status: "queued", findings: undefined, files: undefined, started_at: undefined }),
      ],
    });
    setup(project(), queued, { stored: upload({ status: "extracting" }) });
    expect(
      await (await card("Opengrep")).findByText("Waiting for the archive to be extracted"),
    ).toBeTruthy();
  });

  it("names a queued job's wait for a worker once the archive is ready", async () => {
    const queued = scan({
      status: "queued",
      started_at: undefined,
      finished_at: undefined,
      jobs: [job({ status: "queued", findings: undefined, files: undefined })],
    });
    setup(project(), queued);
    expect(await (await card("Opengrep")).findByText("Waiting for a free worker")).toBeTruthy();
  });

  it("explains each job failure reason", async () => {
    for (const [reason, label, hint] of [
      ["timeout", "Timeout", "The scan ran longer than the configured limit."],
      ["out_of_memory", "Out of memory", "The tool used more memory than its container allows."],
      ["tool_error", "Tool error", "The tool exited with an error. Its log is kept for admins."],
      [
        "output_too_large",
        "Output too large",
        "The tool produced more results than whisker accepts from one job.",
      ],
    ] as const) {
      const failed = scan({
        status: "failed",
        fail_reason: "tool_failed",
        jobs: [
          job({ status: "failed", fail_reason: reason, findings: undefined, files: undefined }),
        ],
      });
      const { unmount } = setup(project(), failed);
      const c = await card("Opengrep");
      expect(c.getByText(label)).toBeTruthy();
      expect(c.getByText(hint)).toBeTruthy();
      expect(
        screen.getByText(/found nothing because it did not finish/).closest("[role=status]")
          ?.textContent,
      ).toBe("1 of 1 tool failed. Opengrep found nothing because it did not finish.");
      unmount();
      vi.unstubAllGlobals();
    }
  });

  it("shows why the upload of a failed scan was rejected", async () => {
    const rejected = scan({
      status: "failed",
      fail_reason: "upload_rejected",
      started_at: undefined,
      upload: {
        id: UPLOAD_ID,
        file_name: "vendor-dump.zip",
        files_deleted_at: "2026-12-19T18:03:00Z",
      },
      jobs: [
        job({ status: "cancelled", findings: undefined, files: undefined, started_at: undefined }),
      ],
    });
    setup(project(), rejected, {
      stored: upload({ status: "rejected", reject_reason: "unsafe_paths" }),
    });
    expect(
      await screen.findByText(
        "The archive contains entries that point outside its folder. No tool ran.",
        { exact: false },
      ),
    ).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toBe(
      "Upload rejected: Unsafe paths. The archive contains entries that point outside its folder. No tool ran.",
    );
    expect(
      (await card("Opengrep")).getByText("Stopped before it finished. No findings from this tool."),
    ).toBeTruthy();
    // The rejection deleted the files: no separate code-deleted notice.
    expect(screen.queryByText(/The code of this scan was deleted/)).toBeNull();
  });

  it("says who cancelled a scan and when its code was deleted", async () => {
    const cancelled = scan({
      status: "cancelled",
      cancelled_by: { id: adminUser.id, username: "srivera" },
      finished_at: "2026-12-19T18:05:00Z",
      upload: { id: UPLOAD_ID, file_name: "a.zip", files_deleted_at: "2027-01-19T10:00:00Z" },
    });
    setup(project(), cancelled);
    expect(
      await screen.findByText("Cancelled by srivera on 19 Dec 2026, 18:05.", { exact: false }),
    ).toBeTruthy();
    expect(
      screen.getByText("The code of this scan was deleted on 19 Jan 2027. Findings are kept."),
    ).toBeTruthy();
  });

  it("reports a scan that does not exist", async () => {
    setup(project(), null);
    expect(
      await screen.findByText("This scan does not exist, or you do not have access to it."),
    ).toBeTruthy();
  });
});
