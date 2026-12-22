import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { setSession } from "../api/client.ts";
import type { Vulnerability, VulnerabilityDetail } from "../features/findings/format.ts";
import type { Project } from "../features/projects/format.ts";
import { fakeApi } from "../test/fakeApi.ts";
import {
  dependencyVulnerability,
  detail,
  FINDING_ID,
  FIRST_SCAN_ID,
  secretVulnerability,
  vulnerability,
  vulnerabilityList,
} from "../test/findings.ts";
import { project, PROJECT_ID, regularUser } from "../test/projects.ts";
import { renderApp } from "../test/render.tsx";
import { scan, SCAN_ID } from "../test/scans.ts";

afterEach(() => {
  setSession(null);
  vi.unstubAllGlobals();
});

const base = `/api/v1/projects/${PROJECT_ID}`;

function setup(
  p: Project,
  v: Vulnerability | null,
  overrides: Partial<VulnerabilityDetail> = {},
  path = `/projects/${p.name}/findings/${FINDING_ID}`,
) {
  const f = v && detail({ ...v, id: FINDING_ID }, overrides);
  const api = fakeApi({
    "GET /api/v1/auth/me": () => ({ status: 200, body: regularUser }),
    "GET /api/v1/projects": (req) => {
      const name = new URL(req.url).searchParams.get("name");
      return { status: 200, body: { projects: name === p.name ? [p] : [] } };
    },
    [`GET ${base}/vulnerabilities/${FINDING_ID}`]: () =>
      f ? { status: 200, body: f } : { status: 404, body: { error: "not found" } },
    [`GET ${base}/scans/${SCAN_ID}`]: () => ({ status: 200, body: scan() }),
    [`GET ${base}/scans`]: () => ({ status: 200, body: { scans: [scan()], total: 1 } }),
    [`GET ${base}/vulnerabilities`]: () => ({
      status: 200,
      // Two pages, so that a list can be left on the second.
      body: { ...vulnerabilityList(v ? [{ ...v, id: FINDING_ID }] : []), total: 60 },
    }),
  });
  const app = renderApp(path);
  return { api, ...app, user: userEvent.setup() };
}

const card = (name: string) => within(screen.getByRole("region", { name }));

describe("FindingDetailPage", () => {
  it("shows the header, the scores, the taxonomy and the description", async () => {
    setup(project(), vulnerability());
    expect(
      await screen.findByRole("heading", { name: "SQL injection in product sort parameter" }),
    ).toBeTruthy();
    await waitFor(() =>
      expect(screen.getByRole("navigation", { name: "Breadcrumb" }).textContent).toBe(
        "Projects / acme-webshop / Findings / SQL injection in product sort parameter",
      ),
    );
    expect(screen.queryByRole("navigation", { name: "Project sections" })).toBeNull();
    expect(screen.queryByRole("button", { name: "New scan" })).toBeNull();
    expect(screen.getByText("Confidence").nextElementSibling?.textContent).toBe("High");
    expect(screen.getByText("SAST · Opengrep 1.9.2 ·", { exact: false })).toBeTruthy();
    expect(screen.getByText("js.express.sqli.string-concat")).toBeTruthy();
    expect(screen.getByText("Open")).toBeTruthy();
    const seen = screen.getByText(/^First seen in scan/);
    expect(seen.textContent).toBe("First seen in scan #9 · last seen in scan #13");
    expect(
      within(seen)
        .getAllByRole("link")
        .map((l) => l.getAttribute("href")),
    ).toEqual([
      `/projects/acme-webshop/scans/${FIRST_SCAN_ID}`,
      `/projects/acme-webshop/scans/${SCAN_ID}`,
    ]);

    const cvss = card("CVSS");
    expect(cvss.getByText("CVSS · shown version 4.0")).toBeTruthy();
    expect(cvss.getByText("9.3")).toBeTruthy();
    expect(cvss.getByText("Critical")).toBeTruthy();
    expect(
      cvss.getByText("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"),
    ).toBeTruthy();
    expect(cvss.getByText("9.8").parentElement?.textContent).toBe("CVSS 3.1 9.8");
    expect(cvss.getByText("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).toBeTruthy();
    expect(card("CWE").getByText("CWE-89")).toBeTruthy();
    expect(card("OWASP Top 10:2025").getByText("A05")).toBeTruthy();
    expect(card("OWASP Top 10:2025").getByText("Injection")).toBeTruthy();

    const description = within(screen.getByRole("region", { name: "Description" }));
    expect(description.getByText(/concatenated into an ORDER BY clause/).textContent).toBe(
      "The sort query parameter is concatenated into an ORDER BY clause.\nAn attacker can inject SQL.",
    );
    expect(description.getByText("Text from the tool, shown as plain text.")).toBeTruthy();
  });

  it("shows the project's version first and the rating of its score", async () => {
    setup(project({ cvss_version: "3.1" }), vulnerability());
    const cvss = within(await screen.findByRole("region", { name: "CVSS" }));
    expect(cvss.getByText("CVSS · shown version 3.1")).toBeTruthy();
    expect(cvss.getByText("9.8")).toBeTruthy();
    expect(cvss.getByText("9.3").parentElement?.textContent).toBe("CVSS 4.0 9.3");
  });

  it("numbers the snippet from the finding's line and highlights it", async () => {
    setup(
      project(),
      vulnerability({
        location: {
          file: "src/lib/<b>images</b>/resize.js",
          start_line: 19,
          start_column: 3,
          end_line: 21,
          end_column: 4,
          snippet: 'exec(\n  "convert " + name,\n  <script>alert(1)</script>);\n',
        },
        owasp: undefined,
        cwe: [78, 77],
      }),
    );
    const location = within(await screen.findByRole("region", { name: "Location · code" }));
    expect(location.getByText("src/lib/<b>images</b>/resize.js")).toBeTruthy();
    expect(location.getByText("lines 19–21")).toBeTruthy();
    const lines = document.querySelectorAll("pre > div");
    expect([...lines].map((l) => l.textContent)).toEqual([
      "19exec(",
      '20  "convert " + name,',
      "21  <script>alert(1)</script>);",
    ]);
    // Scanned code is text: no element was created from it.
    expect(document.querySelector("pre script, pre b")).toBeNull();
    expect(card("OWASP Top 10:2025").getByText("Not mapped")).toBeTruthy();
    expect(
      card("CWE")
        .getAllByRole("listitem")
        .map((l) => l.textContent),
    ).toEqual(["CWE-78", "CWE-77"]);
  });

  const fields = (panel: { getAllByRole: typeof screen.getAllByRole }) =>
    Object.fromEntries(
      panel.getAllByRole("term").map((t) => [t.textContent, t.nextElementSibling?.textContent]),
    );

  it("shows a dependency: versions, vulnerability, manifest and the estimated score", async () => {
    setup(project(), dependencyVulnerability({ id: FINDING_ID }));
    const panel = within(await screen.findByRole("region", { name: "Location · dependency" }));
    expect(fields(panel)).toEqual({
      Package: "lodash",
      "Installed → fixed": "4.17.15→4.17.19",
      Ecosystem: "npm",
      CVE: "CVE-2020-8203",
      Manifest: "package-lock.json",
      Path: "apps/shop/package-lock.json",
    });
    expect(document.querySelector("pre")).toBeNull();
    expect(card("CVSS").getByText("4.0 estimated from 3.1")).toBeTruthy();
    expect(card("CVSS").queryByText("est.")).toBeNull();
  });

  it("says when nothing fixes a dependency and its scores come from the severity", async () => {
    const f = dependencyVulnerability({ id: FINDING_ID, rule_id: "NSWG-ECO-516" });
    f.cvss.v3_1.estimated = true;
    f.location = {
      file: "yarn.lock",
      dependency: { package: "a", installed_version: "1", ecosystem: "npm" },
    };
    setup(project(), f);
    const panel = within(await screen.findByRole("region", { name: "Location · dependency" }));
    expect(fields(panel)).toMatchObject({
      "Installed → fixed": "1→No fixed version yet",
      Advisory: "NSWG-ECO-516",
      Manifest: "yarn.lock",
    });
    expect(card("CVSS").getByText("4.0 estimated from severity")).toBeTruthy();
    expect(card("CVSS").getByText("est.")).toBeTruthy();
  });

  it("shows where a secret is behind a fixed mask", async () => {
    setup(project(), secretVulnerability({ id: FINDING_ID }));
    const panel = within(await screen.findByRole("region", { name: "Location · secret" }));
    expect(fields(panel)).toEqual({
      File: "config/storage/aws.js:7",
      "Secret type": "GitHub Personal Access Token",
      Match: "••••••••••••••••Hidden",
    });
    expect(panel.getByText("Stored redacted. The full value is never kept.")).toBeTruthy();
    expect(document.querySelector("pre")).toBeNull();
  });

  it("copies the path", async () => {
    const { user } = setup(project(), vulnerability());
    const writeText = vi.fn(() => Promise.resolve());
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    await user.click(await screen.findByRole("button", { name: "Copy path" }));
    expect(writeText).toHaveBeenCalledWith("src/routes/products.js");
    expect(await screen.findByRole("button", { name: "Copied" })).toBeTruthy();
    expect(screen.getByText("line 42 · columns 15–72")).toBeTruthy();
  });

  it.each([
    ["open findings", ""],
    ["scan's findings", `?scan=${SCAN_ID}`],
    ["filtered findings", "?q=sql+injection&severity=critical&page=2"],
  ])("goes back to the %s it was opened from", async (_, search) => {
    const list = `/projects/acme-webshop/findings${search}`;
    const { router, user } = setup(project(), vulnerability(), {}, list);
    await user.click(
      await screen.findByRole("link", { name: "SQL injection in product sort parameter" }),
    );
    await user.click(await screen.findByRole("link", { name: "← Back to findings" }));
    expect(router.state.location.pathname).toBe("/projects/acme-webshop/findings");
    expect(router.state.location.search).toBe(search);
    expect(await screen.findByRole("table")).toBeTruthy();
  });

  it("goes back to the open findings from a link of its own", async () => {
    setup(project(), vulnerability());
    const back = await screen.findByRole("link", { name: "← Back to findings" });
    expect(back.getAttribute("href")).toBe("/projects/acme-webshop/findings");
  });

  it("lists the scans that found it, newest first", async () => {
    const v = vulnerability({ new: true });
    setup(project(), v, {
      status: "fixed",
      occurrences: [
        { scan: v.last_scan, tool: "opengrep", new: true, location: v.location },
        {
          scan: v.first_scan,
          tool: "opengrep",
          new: false,
          location: { ...v.location, start_line: 40 },
        },
      ],
      occurrences_total: 120,
    });
    const region = within(await screen.findByRole("region", { name: "Occurrences · 120" }));
    const rows = region.getAllByRole("row").slice(1);
    expect(
      rows.map((r) =>
        within(r)
          .getAllByRole("cell")
          .map((c) => c.textContent),
      ),
    ).toEqual([
      ["Opengrep", "#13", "src/routes/products.js:42", "New"],
      ["Opengrep", "#9", "src/routes/products.js:40", ""],
    ]);
    expect(region.getByRole("link", { name: "#9" }).getAttribute("href")).toBe(
      `/projects/acme-webshop/scans/${FIRST_SCAN_ID}`,
    );
    expect(region.getByText("Showing the newest 2 of 120.")).toBeTruthy();
    expect(screen.getByText("Fixed")).toBeTruthy();
  });

  it("lists every CVE of a dependency with its score and fixed version", async () => {
    const v = dependencyVulnerability();
    const other = {
      v3_1: { vector: "CVSS:3.1/AV:N", score: 5.3, estimated: false },
      v4_0: { vector: "CVSS:4.0/AV:N", score: 6.9, estimated: false },
    };
    setup(project(), v, {
      advisories: [
        { id: "CVE-2020-8203", cvss: v.cvss, severity: "high", fixed_version: "4.17.19" },
        { id: "CVE-2020-28500", cvss: other, severity: "medium" },
      ],
    });
    const panel = within(await screen.findByRole("region", { name: "Location · dependency" }));
    expect(fields(panel)).toMatchObject({ Installed: "4.17.15", Manifest: "package-lock.json" });
    expect(panel.getByText("CVEs · 2")).toBeTruthy();
    expect(panel.getAllByRole("listitem").map((l) => l.textContent)).toEqual([
      "CVE-2020-82038.3est.→4.17.19",
      "CVE-2020-285006.9→No fixed version yet",
    ]);
  });

  it("says when the finding does not exist", async () => {
    setup(project(), null);
    expect(
      await screen.findByText("This finding does not exist, or you do not have access to it."),
    ).toBeTruthy();
  });
});
