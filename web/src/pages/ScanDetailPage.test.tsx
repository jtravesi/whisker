import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { setSession } from "../api/client.ts";
import type { components } from "../api/schema.gen.ts";
import type { Project } from "../features/projects/format.ts";
import type { CodeUpload, Scan, ScanJob } from "../features/scans/format.ts";
import type { Target } from "../features/targets/format.ts";
import { adminUser, fakeApi } from "../test/fakeApi.ts";
import { vulnerabilityList } from "../test/findings.ts";
import { project, PROJECT_ID, regularUser, stubDialogs } from "../test/projects.ts";
import { renderApp } from "../test/render.tsx";
import {
  grayScan,
  job,
  scaJob,
  scan,
  SCAN_ID,
  secretsJob,
  targetScan,
  upload,
  UPLOAD_ID,
  whiteScan,
} from "../test/scans.ts";
import { host, target } from "../test/targets.ts";

type BlockedRequest = components["schemas"]["BlockedRequest"];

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
    expect(c.queryByText(/between files/)).toBeNull();
    expect(screen.queryByRole("button", { name: "Cancel scan" })).toBeNull();
  });

  it("says that values were not followed between files", async () => {
    setup(project(), scan({ jobs: [job({ flows_incomplete: true })] }));
    const c = await card("Opengrep");
    expect(c.getByText("Done")).toBeTruthy();
    expect(c.getByText(/^The analysis between files did not finish\./)).toBeTruthy();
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

describe("ScanDetailPage of a gray box scan", () => {
  const TARGET = `${base}/targets/${targetScan().target?.id ?? ""}`;
  const ago = (seconds: number) => new Date(Date.now() - seconds * 1000).toISOString();
  const zap = (overrides: Parameters<typeof job>[0]) =>
    job({ tool: "zap", files: undefined, ...overrides });
  const open = (s: Scan, p = project()) =>
    setup(p, s, {
      extra: { [`GET ${TARGET}`]: () => ({ status: 404, body: { error: "not found" } }) },
    });
  const running = (session: ScanJob["session"], method?: "token") =>
    grayScan({
      status: "running",
      finished_at: undefined,
      ...(method && { test_user: { id: "e1", name: "Partner", method } }),
      jobs: [
        zap({
          status: "running",
          phase: "signing_in",
          findings: undefined,
          finished_at: undefined,
          session,
        }),
      ],
    });

  it("says as whom, how it signs in and the sign-in hosts", async () => {
    const s = grayScan();
    if (s.target) s.target.scope.sign_in_hosts = [{ host: "sso.example.com", port: 443 }];
    open(s);
    const c = await card("ZAP");
    expect(c.getByText("Sign in, crawl and passive scan")).toBeTruthy();
    const fact = (term: string) =>
      screen.getByText(term, { selector: "dt" }).nextElementSibling?.textContent;
    expect(fact("Mode")).toBe("Gray box");
    expect(fact("Test user")).toBe("Customer");
    expect(fact("Method")).toBe("Login page");
    expect(screen.getByText("sso.example.com:443")).toBeTruthy();
    expect(screen.getByText(/The scope and sign-in hosts at launch/)).toBeTruthy();
  });

  it.each<[string, ScanJob["session"], "token" | undefined, string, RegExp | null]>([
    ["first", { state: "signing_in", renewals: 0 }, undefined, "Signing in…", null],
    [
      "going on",
      { state: "signed_in", renewals: 3, checked_at: ago(20), ends_at: ago(-270) },
      undefined,
      "Signed in",
      /^Last checked 2\d s ago · renewed 3 times · next renewal in 4 min$/,
    ],
    [
      "with a pasted token",
      { state: "signed_in", renewals: 0, checked_at: ago(20), ends_at: ago(-270) },
      "token",
      "Signed in",
      /^Last checked 2\d s ago · ends in 4 min$/,
    ],
    [
      "again",
      { state: "signing_in", renewals: 3, attempt: 2, checked_at: ago(60) },
      undefined,
      "Signing in again…",
      /^It last worked at \d\d:\d\d. Signing in, attempt 2 of 3.$/,
    ],
  ])("shows its session as it goes: %s", async (_, session, method, state, line) => {
    open(running(session, method));
    const c = await card("ZAP");
    expect(c.getByText("Session").textContent).toBe(`Session ${state}`);
    if (line) expect(c.getByText(line)).toBeTruthy();
  });

  it("says that it stayed signed in, and for how long it was not", async () => {
    const session = { state: "signed_in", renewals: 1, lost_seconds: 40 } as const;
    open(grayScan({ jobs: [zap({ phase: "passive", session })] }));
    const c = await card("ZAP");
    expect(c.getByText("Signed in until the end")).toBeTruthy();
    expect(c.getByText("Renewed 1 time · without a session for 40 s")).toBeTruthy();
    expect(c.getByText("✓ Signing in")).toBeTruthy();
    expect(screen.getByText(/^The session was lost for 40 s/).parentElement?.textContent).toBe(
      "The session was lost for 40 s. whisker signed in again, but some pages may have been tested without a session. Findings from that time say so.",
    );
  });

  it.each<[string, Partial<NonNullable<ScanJob["session"]>>, "token" | undefined, RegExp]>([
    [
      "after three attempts",
      { reason: "credentials_refused" },
      undefined,
      /Could not sign in again after 3 attempts: credentials refused. ZAP stopped.$/,
    ],
    ["again and again", {}, undefined, /It was lost again and again right after signing in. ZAP/],
    ["with a pasted token", {}, "token", /whisker cannot renew a pasted token or cookie. ZAP/],
  ])("says why the session was lost: %s", async (_, session, method, text) => {
    const failed = zap({
      status: "failed",
      fail_reason: "session_lost",
      partial: true,
      phase: "active",
      findings: 1,
      session: { state: "lost", renewals: 2, ...session },
    });
    const s = grayScan({ status: "failed", fail_reason: "tool_failed", jobs: [failed] });
    open(method ? { ...s, test_user: { id: "e1", name: "Partner", method } } : s);
    const c = await card("ZAP");
    expect(c.getByText("Session").textContent).toBe("Session Session lost");
    expect(c.getByText(text)).toBeTruthy();
  });

  it("says at which step it could not sign in, and offers the login test to who can run it", async () => {
    const failed = zap({
      status: "failed",
      fail_reason: "sign_in_failed",
      phase: "signing_in",
      findings: undefined,
      requests: { sent: 4, blocked: 0 },
      session: { state: "signing_in", renewals: 0, attempt: 3 },
      sign_in_problem: {
        reason: "credentials_refused",
        step: "password",
        detail: "Invalid user name or password",
      },
    });
    const s = grayScan({ status: "failed", fail_reason: "tool_failed", jobs: [failed] });
    const { user, router, unmount } = open(s);
    const c = await card("ZAP");
    expect(
      c.getByText(
        "Credentials refused at step “Type the password”. The page answered “Invalid user name or password”. Nothing was crawled. No findings.",
      ),
    ).toBeTruthy();
    expect(c.getByText("✕ Signing in")).toBeTruthy();
    expect(c.queryByText("URLs found")).toBeNull();
    expect(c.queryByText("Session")).toBeNull();
    await user.click(c.getByRole("button", { name: "Run the login test" }));
    expect(router.state.location.search).toBe(`?login-test=${s.test_user?.id ?? ""}`);
    unmount();

    open(s, project({ my_role: "viewer" }));
    await card("ZAP");
    expect(screen.queryByRole("button", { name: "Run the login test" })).toBeNull();
  });
});

describe("ScanDetailPage of a black box scan", () => {
  const TARGET = `${base}/targets/${targetScan().target?.id ?? ""}`;
  const fresh = target({ id: targetScan().target?.id ?? "", hosts: [host("staging.example.com")] });
  const facts = (term: string) =>
    screen.getByText(term, { selector: "dt" }).nextElementSibling?.textContent;
  const zap = (overrides: Parameters<typeof job>[0]) =>
    job({ tool: "zap", files: undefined, ...overrides });
  const blocked = (n: number): BlockedRequest[] =>
    Array.from({ length: n }, (_, i) => ({
      method: "GET",
      url: `https://cdn.example.net/${i}.js`,
      reason: "host_not_allowed",
      count: 2,
    }));
  const open = (s: Scan, now: Target | null = fresh, extra: Parameters<typeof fakeApi>[0] = {}) =>
    setup(project(), s, {
      extra: {
        [`GET ${TARGET}`]: () =>
          now ? { status: 200, body: now } : { status: 404, body: { error: "not found" } },
        ...extra,
      },
    });

  it("waits for its turn, without figures", async () => {
    const { api } = open(targetScan({ status: "queued", jobs: [queuedZap] }));
    expect(await screen.findByText(/^Waiting for a free worker/)).toBeTruthy();
    expect(facts("Mode")).toBe("Black box");
    expect(facts("Intensity")).toBe("Passive");
    expect(facts("Target")).toBe("staging-shop");
    expect(screen.queryByText("URLs found")).toBeNull();
    expect(screen.queryByRole("region", { name: /Blocked requests/ })).toBeNull();
    expect(api.calls.some((c) => c.path.includes("/uploads/"))).toBe(false);
  });

  it("shows the phase and the figures while it runs", async () => {
    const running = zap({
      status: "running",
      phase: "active",
      urls: 1310,
      requests: { sent: 22870, blocked: 198 },
      findings: undefined,
      finished_at: undefined,
    });
    const { api } = open(
      targetScan({ status: "running", intensity: "full", finished_at: undefined, jobs: [running] }),
    );
    const c = await card("ZAP");
    expect(c.getByText("Crawl, passive and active scan")).toBeTruthy();
    for (const [n, label] of [
      ["1,310", "URLs found"],
      ["22,870", "Requests sent"],
      ["198", "Requests blocked"],
    ] as const)
      expect(c.getByText(label).previousElementSibling?.textContent).toBe(n);
    expect(c.getByText("✓ Crawling")).toBeTruthy();
    expect(c.getByText("✓ Passive scan")).toBeTruthy();
    expect(c.queryByText("✓ Active scan")).toBeNull();
    expect(c.getByText("Active scan", { selector: "strong" })).toBeTruthy();
    const list = await screen.findByRole("region", { name: "Blocked requests · 198" });
    expect(within(list).getByText(/The list appears when the scan ends/)).toBeTruthy();
    expect(within(list).queryByRole("table")).toBeNull();
    expect(api.calls.some((x) => x.path.includes("blocked-requests"))).toBe(false);
  });

  it("says what a finished passive scan did, and its scope at launch", async () => {
    const done = zap({ phase: "passive", urls: 12, requests: { sent: 40, blocked: 0 } });
    open(targetScan({ jobs: [done] }));
    const c = await card("ZAP");
    expect(c.getByText("✓ Passive scan")).toBeTruthy();
    expect(c.queryByText(/Active scan/)).toBeNull();
    expect(c.getByText("Passive scan: no active phase, no attacks sent.")).toBeTruthy();
    const scope = within(screen.getByRole("region", { name: "Scope used by this scan" }));
    expect(scope.getByText("Authorised by jdoe · 18 Dec 2026")).toBeTruthy();
    expect(scope.getByText("staging.example.com:443")).toBeTruthy();
    expect(scope.getByText("/logout")).toBeTruthy();
    const link = await scope.findByRole("link", { name: "Current target" });
    expect(link.getAttribute("href")).toContain("/targets/");
    expect(scope.queryByText(/later/)).toBeNull();
    // None blocked: there is no list to ask for.
    expect(screen.getByRole("region", { name: "Blocked requests · 0" })).toBeTruthy();
  });

  it.each([
    ["edited", { ...fresh, excluded_paths: [] }, "The target was edited later"],
    ["deleted", null, "The target was deleted later"],
  ])("says that the target was %s after the launch", async (_, now, text) => {
    open(targetScan(), now);
    expect(await screen.findByText(new RegExp(text))).toBeTruthy();
    expect(screen.queryByRole("link", { name: "Current target" }) === null).toBe(now === null);
    expect(screen.queryByRole("link", { name: "staging-shop" }) === null).toBe(now === null);
  });

  it.each([
    ["target_unreachable", "Target unreachable", /could not connect to the target\. No findings/],
    ["invalid_certificate", "Invalid certificate", /certificate of the target is not valid/],
    ["address_not_allowed", "Address not allowed", /an address that is not approved/],
  ] as const)("says why it failed: %s", async (fail_reason, label, hint) => {
    const failed = zap({ status: "failed", fail_reason, findings: undefined });
    open(targetScan({ status: "failed", fail_reason: "tool_failed", jobs: [failed] }));
    const c = await card("ZAP");
    expect(c.getByText(label)).toBeTruthy();
    expect(c.getByText(hint)).toBeTruthy();
    expect(c.queryByText("URLs found")).toBeNull();
    expect(screen.getByText(/ZAP found nothing because it did not finish/)).toBeTruthy();
  });

  it("keeps the partial results of a scan that lost its session", async () => {
    const lost = zap({ status: "failed", fail_reason: "session_lost", partial: true, findings: 1 });
    open(targetScan({ status: "failed", fail_reason: "tool_failed", jobs: [lost] }));
    const notice = (await screen.findByText("Session lost, partial findings.")).parentElement;
    expect(notice?.textContent).toBe(
      "Session lost, partial findings. ZAP stopped so it would not go on without a session. The 1 finding found so far is kept.",
    );
  });

  it("keeps the partial results of the time limit", async () => {
    const partial = zap({
      status: "failed",
      fail_reason: "timeout",
      partial: true,
      findings: 17,
      phase: "active",
      urls: 2040,
      requests: { sent: 61300, blocked: 0 },
    });
    open(
      targetScan({
        status: "failed",
        fail_reason: "tool_failed",
        intensity: "full",
        jobs: [partial],
      }),
    );
    const c = await card("ZAP");
    expect(c.getByText("Stopped at the time limit during the active scan.")).toBeTruthy();
    expect(c.getByText("2,040")).toBeTruthy();
    const notice = screen.getByText("Partial results.").parentElement;
    expect(notice?.textContent).toBe(
      "Partial results. ZAP reached the time limit during the active scan. The 17 findings found so far are kept.",
    );
    expect(screen.queryByText(/found nothing/)).toBeNull();
  });

  it.each([
    [
      403,
      /^The start URL answered 403\. The application may be refusing whisker, .* lets whisker in/,
    ],
    [406, /^The start URL answered 406\. The application may be refusing whisker/],
    [404, /^The start URL answered 404\. This scan may have missed flaws\. Check the start URL/],
    [503, /^The start URL answered 503\. The application failed, .* Check that it works/],
  ])("warns when the start URL answers %i", async (start_error, text) => {
    open(targetScan({ jobs: [zap({ start_error })] }));
    const notice = (await screen.findByText(`The start URL answered ${start_error}.`))
      .parentElement;
    expect(notice?.textContent).toMatch(text);
  });

  it("does not add that warning to a scan that kept nothing", async () => {
    const failed = zap({ status: "failed", fail_reason: "tool_error", start_error: 403 });
    open(targetScan({ status: "failed", fail_reason: "tool_failed", jobs: [failed] }));
    expect(await screen.findByText(/ZAP found nothing/)).toBeTruthy();
    expect(screen.queryByText(/The start URL/)).toBeNull();
  });

  it("lists the blocked requests, by reason and page, as plain text", async () => {
    const hostile = "https://evil.example.net/<img src=x onerror=alert(1)>";
    const all: BlockedRequest[] = [
      { method: "", url: hostile, reason: "malformed", count: 1200 },
      { method: "POST", url: "https://a.example/f", reason: "method_not_allowed", count: 1 },
      ...blocked(23),
    ];
    const done = zap({ phase: "passive", urls: 12, requests: { sent: 40, blocked: 1247 } });
    const path = `${base}/scans/${SCAN_ID}/blocked-requests`;
    const { user, api } = open(targetScan({ jobs: [done] }), fresh, {
      [`GET ${path}`]: (req) => {
        const q = new URL(req.url).searchParams;
        const match = all.filter((r) => !q.get("reason") || r.reason === q.get("reason"));
        const at = Number(q.get("offset"));
        return {
          status: 200,
          body: {
            requests: match.slice(at, at + Number(q.get("limit"))),
            total: match.length,
            reasons: ["malformed", "method_not_allowed", "host_not_allowed"],
          },
        };
      },
    });
    const list = within(await screen.findByRole("region", { name: "Blocked requests · 1,247" }));
    expect(await list.findByText("Showing 1–20 of 25 URLs · 1,247 requests")).toBeTruthy();
    const row = list.getByText(hostile).closest("tr");
    expect(row?.textContent).toBe(`—${hostile}Malformed request1,200`);
    expect(row?.querySelector("a, img")).toBeNull();
    expect(list.getByText("Method not allowed in a passive scan", { selector: "td" })).toBeTruthy();
    const button = (name: string) => list.getByRole("button", { name }) as HTMLButtonElement;
    expect(button("Previous").disabled).toBe(true);
    await user.click(button("Next"));
    expect(await list.findByText("Showing 21–25 of 25 URLs · 1,247 requests")).toBeTruthy();
    expect(button("Next").disabled).toBe(true);

    // Another reason starts from its first page.
    await user.selectOptions(list.getByLabelText("Reason"), "Host or port not in scope");
    expect(await list.findByText("Showing 1–20 of 23 URLs")).toBeTruthy();
    expect(api.calls.filter((c) => c.path === path)).toHaveLength(3);
  });

  it("waits for the last figures and the list of a scan that was just cancelled", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let stopped = false;
    const now = () =>
      targetScan({
        status: "cancelled",
        finished_at: new Date().toISOString(),
        jobs: [
          zap({
            status: "cancelled",
            findings: undefined,
            phase: "crawling",
            urls: 3,
            requests: { sent: 9, blocked: stopped ? 2 : 1 },
          }),
        ],
      });
    try {
      open(now(), fresh, {
        [`GET ${base}/scans/${SCAN_ID}`]: () => ({ status: 200, body: now() }),
        [`GET ${base}/scans/${SCAN_ID}/blocked-requests`]: () => ({
          status: 200,
          body: stopped
            ? { requests: blocked(1), total: 1, reasons: ["host_not_allowed"] }
            : { requests: [], total: 0, reasons: [] },
        }),
      });
      expect(await screen.findByText(/list of these requests is not available/)).toBeTruthy();
      stopped = true;
      await vi.advanceTimersByTimeAsync(3500);
      expect(await screen.findByText("Showing 1–1 of 1 URL · 2 requests")).toBeTruthy();
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("ScanDetailPage of a white box scan", () => {
  const facts = (term: string) =>
    screen.getByText(term, { selector: "dt" }).nextElementSibling?.textContent;
  const waiting = { status: "queued", findings: undefined, files: undefined } as const;
  const open = (s: Scan) =>
    setup(project(), s, {
      extra: {
        [`GET ${base}/targets/${s.target?.id ?? ""}`]: () => ({ status: 200, body: target() }),
      },
    });

  it("shows the code, the target, and who signs in", async () => {
    open(whiteScan());
    for (const tool of ["Opengrep", "Trivy (secrets)", "ZAP"]) await card(tool);
    expect(facts("Mode")).toBe("White box");
    expect(facts("Source code")).toBe("acme-webshop-src.zip");
    expect(facts("Target")).toBe("staging-shop");
    expect(facts("Test user")).toBe("Without signing in");
    expect(screen.getByRole("region", { name: "Scope used by this scan" })).toBeTruthy();
  });

  it.each([
    ["Opengrep", "running", "running", /^Starts when Opengrep finishes/],
    ["the secrets", "done", "running", /^Starts when Trivy \(secrets\) finishes\.$/],
    ["its turn", "done", "done", /^Waiting for a free worker/],
  ] as const)("says that ZAP waits for %s", async (_, code, secrets, text) => {
    open(
      whiteScan({
        status: "running",
        jobs: [
          job({ status: code }),
          job({ tool: "zap", ...waiting }),
          secretsJob({ status: secrets }),
        ],
      }),
    );
    expect((await card("ZAP")).getByText(text)).toBeTruthy();
  });

  it("says what a failed tool of the code means when ZAP ran out of time", async () => {
    open(
      whiteScan({
        status: "failed",
        fail_reason: "tool_failed",
        test_user: grayScan().test_user,
        jobs: [
          job({ status: "failed", fail_reason: "timeout", findings: undefined }),
          job({
            tool: "zap",
            status: "failed",
            fail_reason: "timeout",
            partial: true,
            findings: 2,
          }),
          secretsJob(),
        ],
      }),
    );
    const text = (await screen.findByText("Partial results.")).parentElement?.textContent;
    expect(text).toContain("The 2 findings found so far are kept.");
    expect(text).toContain("Opengrep found nothing because it did not finish.");
    expect(facts("Test user")).toBe("Customer");
  });

  it("warns about the start URL although another tool goes first", async () => {
    open(whiteScan({ jobs: [job(), job({ tool: "zap", files: undefined, start_error: 403 })] }));
    expect(await screen.findByText("The start URL answered 403.")).toBeTruthy();
  });
});
