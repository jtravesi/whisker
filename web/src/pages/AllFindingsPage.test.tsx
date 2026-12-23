import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { setSession } from "../api/client.ts";
import type { AllVulnerabilityList } from "../features/findings/api.ts";
import type { Vulnerability } from "../features/findings/format.ts";
import type { Scan } from "../features/scans/format.ts";
import { fakeApi } from "../test/fakeApi.ts";
import { check } from "../test/filters.ts";
import { detail, vulnerability, vulnerabilityList } from "../test/findings.ts";
import { project, PROJECT_ID, regularUser } from "../test/projects.ts";
import { renderApp } from "../test/render.tsx";
import { job, scaJob, scan, SCAN_ID } from "../test/scans.ts";

afterEach(() => {
  setSession(null);
  vi.unstubAllGlobals();
});

const BILLING_ID = "7a1c2b1e-0000-4000-8000-0000000000a2";
const OLD_ID = "7a1c2b1e-0000-4000-8000-0000000000a3";
const shop = project();
const billing = project({ id: BILLING_ID, name: "billing-api", cvss_version: "3.1" });
const archived = project({ id: OLD_ID, name: "a-old", archived_at: "2026-12-10T10:00:00Z" });

type Found = { of: typeof shop; v: Vulnerability };

function reply(found: Found[], offset: number): AllVulnerabilityList {
  const { vulnerabilities, ...list } = vulnerabilityList(
    found.map((x) => x.v),
    offset,
  );
  return {
    ...list,
    vulnerabilities: vulnerabilities.map((v, i) => {
      const { id, name, cvss_version } = found[offset + i]?.of ?? shop;
      return { ...v, project: { id, name, cvss_version } };
    }),
    projects: new Set(found.map((x) => x.of.id)).size,
    cvss_versions: [...new Set(found.map((x) => x.of.cvss_version))].sort(),
  };
}

function setup(
  found: Found[],
  path = "/findings",
  { scans = [scan()], extra = {} }: { scans?: Scan[]; extra?: Parameters<typeof fakeApi>[0] } = {},
) {
  const all = [archived, shop, billing];
  const api = fakeApi({
    "GET /api/v1/auth/me": () => ({ status: 200, body: regularUser }),
    "GET /api/v1/projects": (req) => {
      const name = new URL(req.url).searchParams.get("name");
      return { status: 200, body: { projects: all.filter((x) => !name || x.name === name) } };
    },
    "GET /api/v1/vulnerabilities": (req) => {
      const query = new URL(req.url).searchParams;
      const of = query.get("project_id");
      const some = found.filter((x) => (of ? x.of.id === of : x.of !== archived));
      return { status: 200, body: reply(some, Number(query.get("offset"))) };
    },
    [`GET /api/v1/projects/${PROJECT_ID}/scans`]: () => ({
      status: 200,
      body: { scans, total: scans.length },
    }),
    [`GET /api/v1/projects/${BILLING_ID}/scans`]: () => ({
      status: 200,
      body: { scans: [], total: 0 },
    }),
    [`GET /api/v1/projects/${OLD_ID}/scans`]: () => ({
      status: 200,
      body: { scans: [], total: 0 },
    }),
    ...extra,
  });
  return { api, ...renderApp(path), user: userEvent.setup() };
}

/** The parameters of each list request, but for the page size. */
const queries = (api: ReturnType<typeof fakeApi>) =>
  api.calls
    .filter((c) => c.path === "/api/v1/vulnerabilities")
    .map((c) => {
      const { limit, ...rest } = Object.fromEntries(new URLSearchParams(c.search));
      expect(limit).toBe("50");
      return rest;
    });

const select = (name: string) => screen.getByRole("combobox", { name }) as HTMLSelectElement;
const options = (name: string) => [...select(name).options].map((o) => o.textContent);

describe("AllFindingsPage", () => {
  it("lists every project's vulnerabilities, each in its CVSS version", async () => {
    const sqli = vulnerability();
    const xss = vulnerability({ title: "Reflected XSS in search" });
    const { api } = setup([
      { of: billing, v: sqli },
      { of: shop, v: xss },
    ]);
    const table = within(await screen.findByRole("table"));
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("Findings");
    const nav = within(screen.getByRole("navigation", { name: "Main" }));
    expect(nav.getByRole("link", { name: "Findings" }).getAttribute("aria-current")).toBe("page");
    expect(table.getAllByRole("columnheader").map((h) => h.textContent)).toEqual([
      "Severity",
      "Finding",
      "Project",
      "Location",
      "CWE / OWASP",
      "CVSS",
      "Status",
    ]);
    const [, first, second] = table.getAllByRole("row").map((r) => within(r));
    expect(first?.getByRole("link", { name: "billing-api" }).getAttribute("href")).toBe(
      "/projects/billing-api",
    );
    expect(first?.getByRole("link", { name: sqli.title }).getAttribute("href")).toBe(
      `/projects/billing-api/findings/${sqli.id}`,
    );
    expect(first?.getByText("9.8")).toBeTruthy();
    expect(first?.getByText("CVSS 3.1")).toBeTruthy();
    expect(second?.getByText("9.3")).toBeTruthy();
    expect(second?.getByText("CVSS 4.0")).toBeTruthy();
    expect(
      screen.getByText(
        "Showing 1–2 of 2 vulnerabilities in 2 projects · Open + Confirmed · most severe first",
      ),
    ).toBeTruthy();
    expect(screen.getByLabelText("Vulnerabilities by severity").textContent).toContain("Critical2");
    expect(queries(api)).toEqual([{ offset: "0" }]);
  });

  it("names the CVSS version in the header when it is the same for all", async () => {
    setup([{ of: billing, v: vulnerability() }]);
    await screen.findByRole("table");
    expect(screen.getByRole("columnheader", { name: "CVSS 3.1" })).toBeTruthy();
    expect(screen.queryByText("CVSS 4.0")).toBeNull();
    expect(screen.getByText(/ in 1 project · /)).toBeTruthy();
  });

  it("filters by project, and then by its scans", async () => {
    const { api, router, user } = setup([
      { of: billing, v: vulnerability() },
      { of: shop, v: vulnerability({ title: "Reflected XSS in search" }) },
    ]);
    await screen.findByRole("table");
    expect(options("Project")).toEqual([
      "All projects",
      "acme-webshop",
      "billing-api",
      "a-old (archived)",
    ]);
    expect(select("Scan").disabled).toBe(true);
    await check(user, "Severity", "Critical");
    await user.selectOptions(select("Project"), "acme-webshop");
    expect(router.state.location.search).toBe("?project=acme-webshop&severity=critical");
    await waitFor(() => expect(options("Scan")).toEqual(["Any", "#13"]));
    expect(select("Scan").disabled).toBe(false);
    await user.selectOptions(select("Scan"), "#13");
    await waitFor(() =>
      expect(queries(api).at(-1)).toEqual({
        offset: "0",
        severity: "critical",
        project_id: PROJECT_ID,
        scan_id: SCAN_ID,
      }),
    );
    expect(await screen.findByText(/^Showing 1–1 of 1 .* in 1 project · scan #13 · /)).toBeTruthy();
    // Another project has other scans.
    await user.selectOptions(select("Project"), "billing-api");
    expect(router.state.location.search).toBe("?project=billing-api&severity=critical");
    await waitFor(() => expect(options("Scan")).toEqual(["Any"]));
    await user.selectOptions(select("Project"), "All projects");
    expect(select("Scan").disabled).toBe(true);
    await waitFor(() => expect(queries(api).at(-1)).toEqual({ offset: "0", severity: "critical" }));
  });

  it("lists an archived project when the URL names it, with one request", async () => {
    const { api } = setup([{ of: archived, v: vulnerability() }], "/findings?project=a-old");
    await screen.findByRole("table");
    expect(select("Project").value).toBe("a-old");
    expect(queries(api)).toEqual([{ offset: "0", project_id: OLD_ID }]);
  });

  it("ignores a scan without a project", async () => {
    const { api } = setup([{ of: shop, v: vulnerability() }], `/findings?scan=${SCAN_ID}`);
    await screen.findByRole("table");
    expect(queries(api)).toEqual([{ offset: "0" }]);
  });

  it("does not list other projects when the one in the URL is missing", async () => {
    const { api } = setup([{ of: shop, v: vulnerability() }], "/findings?project=secret");
    expect(await screen.findByText(/This project does not exist, or you do not have/)).toBeTruthy();
    expect(screen.getByRole("link", { name: "Show all projects" }).getAttribute("href")).toBe(
      "/findings",
    );
    expect(queries(api)).toEqual([]);
  });

  it("does not list another scan when the one in the URL is missing", async () => {
    const { api } = setup(
      [{ of: shop, v: vulnerability() }],
      "/findings?project=acme-webshop&scan=nope",
    );
    expect(await screen.findByText(/This scan does not exist, or you do not have/)).toBeTruthy();
    expect(screen.getByRole("link", { name: "Show all open findings" }).getAttribute("href")).toBe(
      "/findings?project=acme-webshop",
    );
    expect(queries(api)).toEqual([]);
  });

  it("waits for a running scan", async () => {
    setup([], `/findings?project=acme-webshop&scan=${SCAN_ID}`, {
      scans: [scan({ status: "running" })],
    });
    expect((await screen.findByText(/^Scan #13 is running/)).textContent).toContain(
      "Its findings appear here when it finishes.",
    );
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("says when the chosen scan is incomplete or found nothing", async () => {
    setup([], `/findings?project=acme-webshop&scan=${SCAN_ID}`, {
      scans: [
        scan({
          status: "failed",
          jobs: [
            job({
              status: "failed",
              fail_reason: "timeout",
              findings: undefined,
              files: undefined,
            }),
            scaJob({ findings: 0 }),
          ],
        }),
      ],
    });
    expect(
      (await screen.findByText(/^Scan #13 failed/)).closest("[role=status]")?.textContent,
    ).toBe("Scan #13 failed: Opengrep timed out. Showing findings from the tools that finished.");
    expect(await screen.findByText("No findings in scan #13")).toBeTruthy();
    expect(screen.queryByText("No vulnerabilities match these filters")).toBeNull();
  });

  it("keeps filtering when refreshing the projects fails", async () => {
    let fail = false;
    const { api, qc, user } = setup([{ of: shop, v: vulnerability() }], "/findings", {
      extra: {
        "GET /api/v1/projects": () =>
          fail
            ? { status: 500, body: { error: "x" } }
            : { status: 200, body: { projects: [shop, billing] } },
      },
    });
    await screen.findByRole("table");
    fail = true;
    await qc.refetchQueries({ queryKey: ["projects"] });
    await check(user, "Severity", "High");
    await waitFor(() => expect(queries(api).at(-1)).toEqual({ offset: "0", severity: "high" }));
  });

  it("goes to other pages, and to the last one when the URL is past it", async () => {
    const many = Array.from({ length: 74 }, () => ({ of: shop, v: vulnerability() }));
    const { router, user } = setup(many, "/findings?page=9");
    expect(
      await screen.findByText(/^Showing 51–74 of 74 vulnerabilities in 1 project/),
    ).toBeTruthy();
    expect(router.state.location.search).toBe("?page=2");
    await user.click(screen.getByRole("button", { name: "Previous" }));
    expect(await screen.findByText(/^Showing 1–50 of 74 /)).toBeTruthy();
  });

  it("returns from a vulnerability to the filtered list", async () => {
    const v = vulnerability();
    const search = "?project=acme-webshop&severity=critical";
    const { router, user } = setup([{ of: shop, v }], `/findings${search}`, {
      extra: {
        [`GET /api/v1/projects/${PROJECT_ID}/vulnerabilities/${v.id}`]: () => ({
          status: 200,
          body: detail(v),
        }),
      },
    });
    await user.click(await screen.findByRole("link", { name: v.title }));
    await user.click(await screen.findByRole("link", { name: "← Back to findings" }));
    expect(router.state.location.pathname + router.state.location.search).toBe(
      `/findings${search}`,
    );
    expect(await screen.findByRole("table")).toBeTruthy();
  });

  it("says when nothing matches or nothing is open", async () => {
    const { router, user } = setup([], "/findings?q=nothing&project=billing-api");
    expect(await screen.findByText("No vulnerabilities match these filters")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(router.state.location.search).toBe("");
    expect(await screen.findByText("No open findings")).toBeTruthy();
  });

  it("says when the list cannot be loaded", async () => {
    setup([], "/findings", {
      extra: { "GET /api/v1/vulnerabilities": () => ({ status: 500, body: { error: "x" } }) },
    });
    expect(await screen.findByText(/^The findings could not be loaded/)).toBeTruthy();
  });
});
