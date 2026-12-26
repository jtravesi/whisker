import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { setSession } from "../api/client.ts";
import type { components } from "../api/schema.gen.ts";
import type {
  FindingLocation,
  TextField,
  Vulnerability,
  VulnerabilityDetail,
} from "../features/findings/format.ts";
import type { Project } from "../features/projects/format.ts";
import { fakeApi } from "../test/fakeApi.ts";
import {
  dependencyVulnerability,
  detail,
  FINDING_ID,
  FIRST_SCAN_ID,
  secretVulnerability,
  targetVulnerability,
  vulnerability,
  vulnerabilityList,
} from "../test/findings.ts";
import { project, PROJECT_ID, regularUser, stubDialogs } from "../test/projects.ts";
import { renderApp } from "../test/render.tsx";
import { scan, SCAN_ID } from "../test/scans.ts";

afterEach(() => {
  setSession(null);
  vi.unstubAllGlobals();
});

const base = `/api/v1/projects/${PROJECT_ID}`;

interface TextsBody {
  version: number;
  texts: Partial<Record<TextField, string | null>>;
}

type ScoreBody = components["schemas"]["AdjustScoreRequest"];

stubDialogs();

function setup(
  p: Project,
  v: Vulnerability | null,
  overrides: Partial<VulnerabilityDetail> = {},
  path = `/projects/${p.name}/findings/${FINDING_ID}`,
  triage: (f: VulnerabilityDetail) => { status: number; body?: unknown } = () => ({ status: 204 }),
  texts: (f: VulnerabilityDetail, body: TextsBody) => { status: number; body?: unknown } = () => ({
    status: 204,
  }),
  score: (f: VulnerabilityDetail, body: ScoreBody) => { status: number; body?: unknown } = () => ({
    status: 204,
  }),
  calculate: (vector: string) => { status: number; body?: unknown } = (vector) => ({
    status: 200,
    body: { version: "4.0", vector, score: 8.7, severity: "high" },
  }),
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
    [`POST ${base}/vulnerabilities/${FINDING_ID}/triage`]: () =>
      f ? triage(f) : { status: 404, body: { error: "not found" } },
    [`PATCH ${base}/vulnerabilities/${FINDING_ID}/texts`]: (_, body) =>
      f ? texts(f, body as TextsBody) : { status: 404, body: { error: "not found" } },
    [`POST ${base}/vulnerabilities/${FINDING_ID}/score`]: (_, body) =>
      f ? score(f, body as ScoreBody) : { status: 404, body: { error: "not found" } },
    "GET /api/v1/cvss": (req) => calculate(new URL(req.url).searchParams.get("vector") ?? ""),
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
    expect(screen.getByText("Confidence").previousElementSibling?.textContent).toBe("Open");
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
    expect(card("CWE").getByText("Weakness 89")).toBeTruthy();
    expect(card("CAPEC").getByText("CAPEC-66")).toBeTruthy();
    expect(card("CAPEC").getByText("SQL Injection")).toBeTruthy();
    expect(card("CAPEC").queryByRole("button")).toBeNull();
    expect(card("OWASP Top 10:2025").getByText("A05")).toBeTruthy();
    expect(card("OWASP Top 10:2025").getByText("Injection")).toBeTruthy();

    const texts = within(screen.getByRole("region", { name: "Report texts" }));
    expect(texts.getByText("Report language: English")).toBeTruthy();
    expect(texts.getAllByRole("heading").map((h) => h.textContent)).toEqual([
      ...["Report texts", "Title", "Description", "Impact", "Remediation", "Reproduction steps"],
    ]);
    expect(texts.getByText(/concatenated into an ORDER BY clause/).textContent).toBe(
      "The sort query parameter is concatenated into an ORDER BY clause.\nAn attacker can inject SQL.",
    );
    expect(texts.getAllByText("Not written yet.")).toHaveLength(3);
    expect(texts.queryByText(/^Edited by/)).toBeNull();
  });

  it("shows the project's version first and the rating of its score", async () => {
    setup(project({ cvss_version: "3.1" }), vulnerability());
    const cvss = within(await screen.findByRole("region", { name: "CVSS" }));
    expect(cvss.getByText("CVSS · shown version 3.1")).toBeTruthy();
    expect(cvss.getByText("9.8")).toBeTruthy();
    expect(cvss.getByText("9.3").parentElement?.textContent).toBe("CVSS 4.0 9.3");
  });

  it("shows the lines around the matched ones, and highlights only those", async () => {
    const { location } = vulnerability();
    setup(
      project(),
      vulnerability({
        location: {
          ...location,
          start_line: 3,
          end_line: 3,
          snippet: "query(sql);\n",
          context: { before: ["", "<b>a</b>"], after: ["}"], hidden_lines: [1] },
        },
      }),
    );
    await screen.findByRole("region", { name: "Location · code" });
    const lines = [...document.querySelectorAll("pre > div")];
    expect(lines.map((l) => l.textContent)).toEqual([
      "1Hidden: this line has a secret",
      "2<b>a</b>",
      "3query(sql);",
      "4}",
    ]);
    expect(lines.map((l) => l.className.includes("codeHit"))).toEqual([false, false, true, false]);
    expect(document.querySelector("pre b")).toBeNull();
  });

  it("shows how the value gets to the flaw, as text", async () => {
    const { location } = vulnerability();
    setup(
      project(),
      vulnerability({
        location: {
          ...location,
          data_flow: {
            steps: [
              { kind: "source", file: "src/in.js", line: 3, code: "req.query.q", hidden: false },
              { kind: "step", file: "src/in.js", line: 4, code: "", hidden: true },
              { kind: "sink", file: "src/db.js", line: 9, code: "<b>query</b>(q)", hidden: false },
            ],
            parameters: [{ name: "q", in: "query" }],
          },
        },
      }),
    );
    const flow = await screen.findByRole("list", { name: "Data flow" });
    expect(
      within(flow)
        .getAllByRole("listitem")
        .map((l) => l.textContent),
    ).toEqual([
      "Sourcereq.query.qsrc/in.js:3",
      "StepHidden: this line has a secretsrc/in.js:4",
      "Sink<b>query</b>(q)src/db.js:9",
    ]);
    expect(flow.querySelector("b")).toBeNull();
  });

  it("has no data flow when it is not known", async () => {
    setup(project(), vulnerability());
    await screen.findByRole("region", { name: "Location · code" });
    expect(screen.queryByText("Data flow")).toBeNull();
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
    ).toEqual(["CWE-78Weakness 78", "CWE-77Weakness 77"]);
  });

  it("shows three attack patterns and offers the rest", async () => {
    const pattern = (id: number) => ({ id, name: `Pattern <b>${id}</b>` });
    const { user } = setup(project(), vulnerability(), {
      attack_patterns: [66, 7, 108, 109].map(pattern),
      weaknesses: [{ id: 89 }],
    });
    await screen.findByRole("region", { name: "CAPEC" });
    const items = () =>
      card("CAPEC")
        .getAllByRole("listitem")
        .map((l) => l.textContent);
    expect(items()).toEqual([
      "CAPEC-66Pattern <b>66</b>",
      "CAPEC-7Pattern <b>7</b>",
      "CAPEC-108Pattern <b>108</b>",
    ]);
    // A CWE that MITRE's catalogue does not have.
    expect(card("CWE").getByRole("listitem").textContent).toBe("CWE-89");
    await user.click(card("CAPEC").getByRole("button", { name: "Show all 4" }));
    expect(items()).toHaveLength(4);
    await user.click(card("CAPEC").getByRole("button", { name: "Show fewer" }));
    expect(items()).toHaveLength(3);
  });

  it("says when there is no attack pattern", async () => {
    setup(project(), vulnerability(), { attack_patterns: [] });
    const capec = within(await screen.findByRole("region", { name: "CAPEC" }));
    expect(capec.getByText("MITRE lists none for this weakness")).toBeTruthy();
    expect(capec.queryByRole("list")).toBeNull();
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
    f.cvss.v3_1.estimated_from = "published_severity";
    f.cvss.v4_0.estimated_from = "published_severity";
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

  describe("of a target", () => {
    const http = {
      method: "POST",
      url: "https://staging.example.com/login",
      parameter: "email",
    };
    const evidence = {
      found_as: { signed_in: false },
      text: "SQLITE_ERROR",
      request: {
        text: `POST https://staging.example.com/login HTTP/1.1\nHost: staging.example.com\n\n{"email":"'","password":"x"}`,
        cut: false,
      },
      response: { text: "HTTP/1.1 500 Error\n\n<b>SQLITE_ERROR</b>: near", cut: false },
      urls: [http.url],
      urls_total: 1,
    };
    const open = (e: Partial<typeof evidence>, location: FindingLocation = { http }) => {
      return setup(
        project(),
        detail(targetVulnerability({ location }), { evidence: { ...evidence, ...e } }),
      );
    };
    const panel = async () =>
      within(await screen.findByRole("region", { name: "Location · HTTP" }));
    const marks = (el: HTMLElement) => [...el.querySelectorAll("mark")].map((m) => m.textContent);
    const isOpen = (el: HTMLElement) => el.closest("details")?.open;

    it("says who found it, that the credentials are hidden, and that the session was lost", async () => {
      const customer = { signed_in: true, test_user: "Customer" };
      const v = targetVulnerability({
        location: { http },
        found_as: [{ signed_in: false }, customer],
      });
      const secret = { text: "GET /account HTTP/1.1\nCookie: session=[hidden]", cut: false };
      const { unmount } = setup(project(), v, {
        evidence: { ...evidence, found_as: customer, request: secret, session_lost: true },
        occurrences: detail(v).occurrences.map((o) => ({ ...o, found_as: customer })),
      });
      const p = await panel();
      expect(p.getByText("Found as").nextElementSibling?.textContent).toBe("Customer");
      expect(p.getByText(/whisker replaced the test user’s credentials/)).toBeTruthy();
      expect(screen.getAllByText("Without signing in")).toHaveLength(1);
      const table = within(screen.getByRole("region", { name: /^Occurrences/ }));
      expect(table.getByRole("columnheader", { name: "Found as" })).toBeTruthy();
      expect(table.getAllByText("Customer").length).toBeGreaterThan(0);
      expect(
        screen.getByText("Maybe tested without a session.").parentElement?.textContent,
      ).toMatch(/while the session was lost in scan #\d+. Check it by hand.$/);
      unmount();

      // Nobody's credentials were in it, whatever its text says.
      setup(project(), v, { evidence: { ...evidence, request: secret } });
      expect((await panel()).queryByText(/whisker replaced/)).toBeNull();
      expect(screen.queryByText("Maybe tested without a session.")).toBeNull();
    });

    it("shows the request and the response, with the parameter and the evidence highlighted", async () => {
      open({});
      const p = await panel();
      expect(p.getByText("POST", { selector: "span" })).toBeTruthy();
      expect(p.getByText(http.url)).toBeTruthy();
      expect(p.getByText("Parameter").nextElementSibling?.textContent).toBe("email");
      expect(p.getByText("Evidence").nextElementSibling?.textContent).toBe("SQLITE_ERROR");
      const request = p.getByLabelText("Evidence request");
      expect(request.textContent).toBe(evidence.request.text);
      expect(marks(request)).toEqual([`"email":"'"`]);
      expect(isOpen(request)).toBe(true);
      const response = p.getByLabelText("Evidence response");
      // The page of the application is text here.
      expect(response.textContent).toBe(evidence.response.text);
      expect(marks(response)).toEqual(["SQLITE_ERROR"]);
      expect(response.querySelector("b")).toBeNull();
      expect(p.getByText("· parameter highlighted")).toBeTruthy();
      expect(p.queryByRole("link")).toBeNull();
      expect(screen.getByText(/DAST · ZAP/)).toBeTruthy();
      // In the list of scans that found it too.
      expect(screen.getAllByTitle(`POST ${http.url}`)).not.toHaveLength(0);
      expect(screen.queryByRole("region", { name: /Affected URLs/ })).toBeNull();
    });

    it("shows one with nothing to highlight, cut and binary", async () => {
      const location = { http: { method: "GET", url: http.url, parameter: "x-frame-options" } };
      setup(
        project(),
        detail(targetVulnerability({ location }), {
          evidence: {
            found_as: { signed_in: false },
            request: { text: "GET / HTTP/1.1", cut: true },
            response: {
              text: "HTTP/1.1 200 OK",
              cut: false,
              binary: { type: "image/png", size: 48211 },
            },
            urls: [http.url],
            urls_total: 1,
          },
        }),
      );
      const p = await panel();
      expect(p.getByText("Parameter").nextElementSibling?.textContent).toBe("x-frame-options");
      expect(p.queryByText("Evidence")).toBeNull();
      const request = p.getByLabelText("Evidence request");
      expect(isOpen(request)).toBe(false);
      expect(marks(request)).toEqual([]);
      expect(p.queryByText(/highlighted/)).toBeNull();
      expect(p.getByText("It was longer: whisker keeps the first 16 KB.")).toBeTruthy();
      expect(isOpen(p.getByLabelText("Evidence response"))).toBe(true);
      expect(p.getByText("Binary body (image/png, 47 KB) not shown.")).toBeTruthy();
    });

    it("says when there is no parameter", async () => {
      open({}, { http: { method: "GET", url: http.url } });
      const p = await panel();
      expect(p.getByText("Parameter").nextElementSibling?.textContent).toBe("None");
      expect(isOpen(p.getByLabelText("Evidence request"))).toBe(false);
    });

    it("lists a few affected URLs without a filter", async () => {
      open({ urls: [http.url, "https://staging.example.com/<img src=x>"], urls_total: 2 });
      const list = await screen.findByRole("region", { name: "Affected URLs · 2" });
      expect(
        within(list)
          .getAllByRole("listitem")
          .map((x) => x.textContent),
      ).toEqual([http.url, "https://staging.example.com/<img src=x>"]);
      expect(list.querySelector("a, img, input, button")).toBeNull();
    });

    it("filters, shows and copies many affected URLs", async () => {
      const urls = Array.from({ length: 40 }, (_, i) => `https://staging.example.com/Page${i}`);
      const { user } = open({ urls, urls_total: 1200 });
      const writeText = vi.fn(() => Promise.resolve());
      Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
      const list = within(await screen.findByRole("region", { name: "Affected URLs · 1,200" }));
      const shown = () => list.queryAllByRole("listitem").length;
      expect(shown()).toBe(10);
      expect(list.getByText(/^Showing 10 of 40\. The same issue/)).toBeTruthy();
      expect(list.getByText("whisker keeps the first 40 of 1,200 URLs.")).toBeTruthy();
      await user.click(list.getByRole("button", { name: "Show all 40" }));
      expect(shown()).toBe(40);
      await user.type(list.getByRole("searchbox", { name: "Filter URLs" }), "page3");
      expect(list.getByText(/^Showing 11 of 11 that match\./)).toBeTruthy();
      await user.click(list.getByRole("button", { name: "Copy list" }));
      expect(writeText).toHaveBeenCalledWith(urls.filter((u) => u.includes("Page3")).join("\n"));
      await user.type(list.getByRole("searchbox", { name: "Filter URLs" }), "x");
      expect(list.getByText("No URL matches the filter.")).toBeTruthy();
      expect(shown()).toBe(0);
    });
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
    expect(screen.getByText("Confidence").previousElementSibling?.textContent).toBe("Fixed");
  });

  it("lists every CVE of a dependency with its score and fixed version", async () => {
    const v = dependencyVulnerability();
    const other = {
      v3_1: { vector: "CVSS:3.1/AV:N", score: 5.3, estimated: false, adjusted: false },
      v4_0: { vector: "CVSS:4.0/AV:N", score: 6.9, estimated: false, adjusted: false },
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

const jane = {
  id: "6f1c2b1e-0000-4000-8000-0000000000d1",
  username: "jdoe",
  display_name: "Jane Doe",
};

describe("Triage", () => {
  const radio = (name: string) => screen.getByRole<HTMLInputElement>("radio", { name });
  const comment = () =>
    screen.getByRole<HTMLTextAreaElement>("textbox", {
      name: "Comment · optional, shown in reports",
    });
  const posts = (api: ReturnType<typeof setup>["api"]) =>
    api.calls.filter((c) => c.method === "POST").map((c) => c.body);
  const open = async (
    triage?: (f: VulnerabilityDetail) => { status: number; body?: unknown },
    p = project({ my_role: "analyst" }),
  ) => {
    const app = setup(p, vulnerability(), {}, undefined, triage);
    await screen.findByRole("heading", { name: "Triage" });
    return app;
  };

  it("saves the status with a comment and shows both", async () => {
    const { api, user } = await open((f) => {
      f.status = "accepted-risk";
      f.history.unshift({
        kind: "status",
        at: new Date().toISOString(),
        user: jane,
        from_status: "open",
        to_status: "accepted-risk",
        comment: "<b>Internal</b> tool",
      });
      f.history_total = 2;
      return { status: 204 };
    });
    expect(screen.getAllByRole("radio").map((r) => r.parentElement?.textContent)).toEqual([
      ...["Open", "Confirmed", "False positive", "Accepted risk", "Fixed"],
    ]);
    expect(radio("Open").checked).toBe(true);
    await user.click(radio("Accepted risk"));
    await user.type(comment(), " <b>Internal</b> tool ");
    const before = api.calls.length;
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText("“<b>Internal</b> tool”")).toBeTruthy();
    await waitFor(() => expect(comment().value).toBe(""));
    expect(posts(api)).toEqual([
      { seen_status: "open", status: "accepted-risk", comment: "<b>Internal</b> tool" },
    ]);
    expect(radio("Accepted risk").checked).toBe(true);
    expect(screen.getByText("Saved.")).toBeTruthy();
    expect(screen.queryByText(/while you were on this page/)).toBeNull();
    expect(screen.getByText("Confidence").previousElementSibling?.textContent).toBe(
      "Accepted risk",
    );
    // The project's open findings may have changed.
    expect(api.calls.slice(before).some((c) => c.path === "/api/v1/projects")).toBe(true);
  });

  it("asks for something to save", async () => {
    const { api, user } = await open();
    await user.type(comment(), "   ");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(screen.getByRole("alert").textContent).toBe("Choose another status or write a comment.");
    expect(posts(api)).toEqual([]);
    await user.type(comment(), "Same as #9");
    expect(screen.queryByRole("alert")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(posts(api)).toEqual([{ seen_status: "open", status: "open", comment: "Same as #9" }]),
    );
  });

  it("shows the current status after a conflict and keeps the comment", async () => {
    let first = true;
    const { api, user } = await open((f) => {
      if (!first) {
        f.status = "false-positive";
        return { status: 204 };
      }
      first = false;
      f.status = "fixed";
      return { status: 409, body: { error: "status_changed" } };
    });
    await user.click(radio("False positive"));
    await user.type(comment(), "Test code");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect((await screen.findByText(/^The status changed to Fixed/)).textContent).toBe(
      "The status changed to Fixed while you were on this page. Your change was not saved, and your comment is still here: check it and save again.",
    );
    expect(radio("Fixed").checked).toBe(true);
    expect(comment().value).toBe("Test code");
    await user.click(radio("False positive"));
    expect(screen.queryByText(/^The status changed to/)).toBeNull();
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(comment().value).toBe(""));
    expect(posts(api)).toEqual([
      { seen_status: "open", status: "false-positive", comment: "Test code" },
      { seen_status: "fixed", status: "false-positive", comment: "Test code" },
    ]);
  });

  it("does not say that a change was lost when the answer was", async () => {
    const { user } = await open((f) => {
      f.status = "confirmed";
      return { status: 502 };
    });
    await user.click(radio("Confirmed"));
    await user.type(comment(), "Reproduced");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText(/^whisker did not confirm the change/)).toBeTruthy();
    await waitFor(() =>
      expect(screen.getByText("Confidence").previousElementSibling?.textContent).toBe("Confirmed"),
    );
    await user.type(comment(), ".");
    expect(screen.queryByText(/^The status changed to/)).toBeNull();
    expect(screen.getByText(/^whisker did not confirm the change/)).toBeTruthy();
    expect(comment().value).toBe("Reproduced.");
  });

  it("keeps the comment when the project is archived meanwhile", async () => {
    const p = project({ my_role: "analyst" });
    const { user } = await open(() => {
      p.archived_at = "2026-12-20T10:00:00Z";
      return { status: 409, body: { error: "archived" } };
    }, p);
    await user.type(comment(), "A long comment");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText(/^You can no longer triage this finding/)).toBeTruthy();
    expect(screen.getByRole<HTMLTextAreaElement>("textbox").value).toBe("A long comment");
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
  });

  it("keeps what was written when it cannot be saved", async () => {
    const { user } = await open(() => ({ status: 400, body: { error: "invalid request" } }));
    await user.click(radio("Confirmed"));
    await user.type(comment(), "Reproduced");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect((await screen.findByRole("alert")).textContent).toBe(
      "The change could not be saved. Try again.",
    );
    expect(radio("Confirmed").checked).toBe(true);
    expect(comment().value).toBe("Reproduced");
  });

  it("counts the characters of a long comment", async () => {
    const { user } = await open();
    await user.click(comment());
    await user.paste("a".repeat(1799));
    expect(screen.queryByText(/\/ 2,000/)).toBeNull();
    await user.paste("a".repeat(300));
    expect(screen.getByText("2,000 / 2,000")).toBeTruthy();
  });

  it.each([
    ["a Viewer", { my_role: "viewer" as const }],
    ["an archived project", { archived_at: "2026-12-20T10:00:00Z" }],
  ])("is read-only for %s", async (_, p) => {
    setup(project(p), vulnerability(), {
      status: "confirmed",
      status_comment: { text: "Fix <i>planned</i>", user: jane, at: "2026-12-11T09:00:00Z" },
    });
    const panel = within(await screen.findByRole("region", { name: "Triage" }));
    expect(panel.getByText("Status").nextElementSibling?.textContent).toBe("Confirmed");
    expect(panel.getByText("Latest comment · shown in reports")).toBeTruthy();
    expect(panel.getByText("“Fix <i>planned</i>”")).toBeTruthy();
    expect(panel.getByText(/^Jane Doe ·/).textContent).toBe("Jane Doe · 11 Dec 2026");
    expect(screen.queryByRole("radio")).toBeNull();
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
  });
});

describe("History", () => {
  it("says who or which scan did what, newest first", async () => {
    const scan = { id: SCAN_ID, number: 13 };
    const at = "2026-12-11T09:00:00Z";
    const score = (from: number, to: number) => ({
      cvss_version: "4.0" as const,
      from_cvss: { vector: "CVSS:4.0/a", score: from },
      to_cvss: { vector: "CVSS:4.0/b", score: to },
    });
    setup(project(), vulnerability(), {
      history: [
        { kind: "comment", at, user: { ...jane, display_name: "" }, comment: "One\nTwo" },
        { kind: "status", at, scan, from_status: "confirmed", to_status: "fixed" },
        { kind: "status", at, user: jane, from_status: "open", to_status: "confirmed" },
        { kind: "edited", at, user: jane, text_field: "reproduction" },
        { kind: "restored", at, user: jane, text_field: "title" },
        { kind: "score_ended", at, scan, ...score(0, 9.3) },
        { kind: "score_restored", at, user: jane, ...score(5, 9.3) },
        {
          kind: "score_adjusted",
          at,
          user: jane,
          ...score(9.3, 5),
          justification: "Not <b>public</b>",
        },
        { kind: "found", at, scan: { id: FIRST_SCAN_ID, number: 9 } },
      ],
      history_total: 130,
    });
    const region = within(await screen.findByRole("region", { name: "History" }));
    expect(region.getAllByRole("listitem").map((l) => l.textContent)).toEqual([
      "JDjdoe added a comment11 Dec 2026“One\nTwo”",
      "Wwhisker changed status Confirmed → Fixed in scan #1311 Dec 2026",
      "JDJane Doe changed status Open → Confirmed11 Dec 2026",
      "JDJane Doe edited Reproduction steps11 Dec 2026",
      "JDJane Doe restored the original Title11 Dec 2026",
      "Wwhisker ended the adjusted CVSS 4.0 0.0 → 9.3 in scan #13, which found a new CVE or advisory11 Dec 2026CVSS:4.0/a → CVSS:4.0/b",
      "JDJane Doe restored the original CVSS 4.0 5.0 → 9.311 Dec 2026CVSS:4.0/a → CVSS:4.0/b",
      "JDJane Doe adjusted CVSS 4.0 9.3 → 5.011 Dec 2026CVSS:4.0/a → CVSS:4.0/b“Not <b>public</b>”",
      "Wwhisker found in scan #911 Dec 2026",
    ]);
    expect(region.getByText("Showing the newest 9 of 130.")).toBeTruthy();
  });
});

describe("Report texts", () => {
  /** What the API does with a change that it accepts. */
  const apply = (f: VulnerabilityDetail, { texts }: TextsBody, by = jane) => {
    for (const [key, text] of Object.entries(texts)) {
      const field = key as TextField;
      const { original } = f.texts[field];
      f.texts[field] =
        text === null
          ? { text: original, original }
          : { text, original, edited_by: by, edited_at: new Date().toISOString() };
    }
    f.texts.version += 1;
    f.title = f.texts.title.text;
    return { status: 204 };
  };
  const section = () => within(screen.getByRole("region", { name: "Report texts" }));
  const box = (name: string) =>
    section().getByRole<HTMLTextAreaElement | HTMLInputElement>("textbox", { name });
  // The Triage panel has a Save button too.
  const button = (name: string) => section().getByRole("button", { name });
  const saved = (api: ReturnType<typeof setup>["api"]) =>
    api.calls.filter((c) => c.method === "PATCH").map((c) => c.body);
  const open = async (
    texts: Parameters<typeof setup>[5] = apply,
    p = project({ my_role: "analyst" }),
  ) => {
    const app = setup(p, vulnerability(), {}, undefined, undefined, texts);
    await app.user.click(await screen.findByRole("button", { name: "Edit texts" }));
    return app;
  };
  const replace = async (user: ReturnType<typeof setup>["user"], name: string, text: string) => {
    await user.clear(box(name));
    await user.type(box(name), text);
  };

  it("saves only what changed and shows who edited it", async () => {
    const { api, user } = await open();
    expect(box("Title").value).toBe("SQL injection in product sort parameter");
    await replace(user, "Title", "Orders can be read");
    await user.type(box("Impact"), "All <b>orders</b>");
    // Changed and written back: not a change.
    await user.type(box("Description"), "x{Backspace}");
    await user.click(button("Save"));
    expect(await screen.findByRole("heading", { name: "Orders can be read" })).toBeTruthy();
    expect(saved(api)).toEqual([
      { version: 0, texts: { title: "Orders can be read", impact: "All <b>orders</b>" } },
    ]);
    expect(screen.getByText("All <b>orders</b>")).toBeTruthy();
    expect(screen.getAllByText(/^Edited by Jane Doe/)).toHaveLength(2);
    expect(
      within(screen.getByRole("region", { name: "Report texts" })).queryByRole("textbox"),
    ).toBeNull();
  });

  it("leaves edit mode without saving", async () => {
    const { api, user } = await open();
    await user.type(box("Impact"), "Nope");
    await user.click(button("Cancel"));
    await user.click(button("Edit texts"));
    expect(box("Impact").value).toBe("");
    await user.click(button("Save"));
    expect(button("Edit texts")).toBeTruthy();
    expect(saved(api)).toEqual([]);
  });

  it("needs a title and counts long texts", async () => {
    const { api, user } = await open();
    await user.clear(box("Title"));
    await user.click(button("Save"));
    expect(screen.getByRole("alert").textContent).toBe("Write a title, or restore the original.");
    expect(saved(api)).toEqual([]);
    await user.type(box("Title"), "a".repeat(180));
    expect(screen.getByText("180 / 200")).toBeTruthy();
    await user.click(box("Impact"));
    await user.paste("a".repeat(10_100));
    expect(screen.getByText("10,000 / 10,000")).toBeTruthy();
  });

  it("keeps what was written after a conflict and shows the current text", async () => {
    const sam = { ...jane, display_name: "Sam Rivera" };
    let first = true;
    const { api, user } = await open((f, body) => {
      if (!first) return apply(f, body);
      first = false;
      apply(f, { version: 0, texts: { impact: "Theirs", remediation: "Also theirs" } }, sam);
      return { status: 409, body: { error: "texts_changed" } };
    });
    await user.type(box("Impact"), "Mine");
    await user.click(button("Save"));
    expect(await screen.findByText(/^Someone else changed the texts/)).toBeTruthy();
    expect(box("Impact").value).toBe("Mine");
    expect(screen.getByText("Current impact, which yours replaces")).toBeTruthy();
    expect(screen.getByText("Theirs")).toBeTruthy();
    // What was not being changed shows the new text.
    expect(box("Remediation").value).toBe("Also theirs");
    await user.click(button("Save"));
    expect(await screen.findByText("Mine")).toBeTruthy();
    expect(saved(api)).toEqual([
      { version: 0, texts: { impact: "Mine" } },
      { version: 1, texts: { impact: "Mine" } },
    ]);
  });

  it("lets a text be emptied after a conflict", async () => {
    let first = true;
    const { api, user } = await open((f, body) => {
      if (!first) return apply(f, body);
      first = false;
      apply(f, { version: 0, texts: { impact: "Theirs" } });
      return { status: 409, body: { error: "texts_changed" } };
    });
    await user.type(box("Impact"), "Mine");
    await user.click(button("Save"));
    await screen.findByText(/^Someone else changed the texts/);
    await user.clear(box("Impact"));
    expect(box("Impact").value).toBe("");
    await user.click(button("Save"));
    await waitFor(() => expect(saved(api)).toHaveLength(2));
    expect(saved(api)[1]).toEqual({ version: 1, texts: { impact: "" } });
  });

  it("refuses each new change by someone else, also after a refetch", async () => {
    let now: VulnerabilityDetail | undefined;
    const { api, user } = await open((f, body) => {
      now = f;
      if (f.texts.version === 0) apply(f, { version: 0, texts: { impact: "Sam's" } });
      return body.version === f.texts.version
        ? apply(f, body)
        : { status: 409, body: { error: "texts_changed" } };
    });
    await user.type(box("Impact"), "Mine");
    await user.click(button("Save"));
    await screen.findByText("Sam's");
    if (now) apply(now, { version: 1, texts: { impact: "Lee's" } });
    // Coming back to the window reads the finding again.
    const reads = () => api.calls.filter((c) => c.path.endsWith(FINDING_ID)).length;
    const before = reads();
    window.dispatchEvent(new Event("visibilitychange"));
    await waitFor(() => expect(reads()).toBeGreaterThan(before));
    await screen.findByText("Lee's");
    await user.click(button("Save"));
    await waitFor(() => expect(saved(api)).toHaveLength(2));
    await waitFor(() => expect(button("Save")).toHaveProperty("disabled", false));
    await user.click(button("Save"));
    await screen.findByRole("button", { name: "Edit texts" });
    expect(saved(api).map((b) => (b as TextsBody).version)).toEqual([0, 1, 2]);
  });

  it("makes one line of a pasted title", async () => {
    const { api, user } = await open();
    await user.clear(box("Title"));
    await user.click(box("Title"));
    await user.paste("SQLi\torders");
    await user.click(button("Save"));
    await screen.findByRole("button", { name: "Edit texts" });
    expect(saved(api)).toEqual([{ version: 0, texts: { title: "SQLi orders" } }]);
  });

  it("does not save twice when only the answer was lost", async () => {
    const { api, user } = await open((f, body) => {
      apply(f, body);
      return { status: 502 };
    });
    await user.type(box("Impact"), "Mine");
    await user.click(button("Save"));
    expect(await screen.findByText(/^whisker did not confirm the change/)).toBeTruthy();
    expect(box("Impact").value).toBe("Mine");
    await screen.findByText(/^Edited by Jane Doe/);
    await user.click(button("Save"));
    expect(screen.queryByRole("textbox", { name: "Impact" })).toBeNull();
    expect(saved(api)).toHaveLength(1);
  });

  it("restores a text after confirming, and keeps the others being written", async () => {
    const { api, user } = await open();
    await user.type(box("Impact"), "First");
    await replace(user, "Title", "Mine");
    await user.click(button("Save"));
    await user.click(await screen.findByRole("button", { name: "Edit texts" }));
    await user.type(box("Remediation"), "Later");
    await user.click(button("Restore original: Impact"));
    let dialog = within(screen.getByRole("dialog", { name: "Restore the original impact?" }));
    expect(dialog.getByText(/Jane Doe's edit/).textContent).toBe(
      "Jane Doe's edit is removed: Opengrep gives no text here. The edit stays in the history.",
    );
    await user.click(dialog.getByRole("button", { name: "Restore original" }));
    await waitFor(() => expect(box("Impact").value).toBe(""));
    expect(box("Remediation").value).toBe("Later");
    await user.click(button("Save"));
    await screen.findByRole("button", { name: "Edit texts" });
    await user.click(button("Restore original: Title"));
    dialog = within(screen.getByRole("dialog", { name: "Restore the original title?" }));
    expect(dialog.getByText(/Jane Doe's edit/).textContent).toBe(
      "Jane Doe's edit is replaced by the text from Opengrep. The edit stays in the history.",
    );
    await user.click(dialog.getByRole("button", { name: "Restore original" }));
    expect(
      await screen.findByRole("heading", { name: "SQL injection in product sort parameter" }),
    ).toBeTruthy();
    expect(saved(api).slice(1)).toEqual([
      { version: 1, texts: { impact: null } },
      { version: 2, texts: { remediation: "Later" } },
      { version: 3, texts: { title: null } },
    ]);
  });

  it("does not restore over someone else's change", async () => {
    const sam = { ...jane, display_name: "Sam Rivera" };
    const { api, user } = await open((f, body) => {
      if (body.version !== f.texts.version || f.texts.version === 1) {
        if (f.texts.version === 1) apply(f, { version: 1, texts: { impact: "Theirs" } }, sam);
        return { status: 409, body: { error: "texts_changed" } };
      }
      return apply(f, body);
    });
    await user.type(box("Impact"), "Mine");
    await user.click(button("Save"));
    await user.click(await screen.findByRole("button", { name: "Restore original: Impact" }));
    await user.click(button("Restore original"));
    expect(await screen.findByText(/^Someone else has changed the texts/)).toBeTruthy();
    // Theirs is not what the dialog asked about.
    expect(button("Restore original")).toHaveProperty("disabled", true);
    await user.click(button("Cancel"));
    expect(screen.getByText("Theirs")).toBeTruthy();
    expect(saved(api)).toHaveLength(2);
  });

  it("keeps what was written when the project is archived meanwhile", async () => {
    const p = project({ my_role: "analyst" });
    const { user } = await open(() => {
      p.archived_at = "2026-12-20T10:00:00Z";
      return { status: 409, body: { error: "archived" } };
    }, p);
    await user.type(box("Impact"), "A long text");
    await user.click(button("Save"));
    expect(await screen.findByText(/^You can no longer edit these texts/)).toBeTruthy();
    expect(box("Impact").value).toBe("A long text");
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
    await user.click(button("Close"));
    expect(screen.queryByRole("textbox")).toBeNull();
  });

  it.each([
    ["a Viewer", { my_role: "viewer" as const }],
    ["an archived project", { archived_at: "2026-12-20T10:00:00Z" }],
  ])("is read-only for %s", async (_, p) => {
    const text = { text: "Mine", original: "", edited_by: jane, edited_at: "2026-12-11T09:00:00Z" };
    const f = detail(vulnerability());
    setup(project(p), vulnerability(), { texts: { ...f.texts, version: 1, impact: text } });
    expect((await screen.findByText(/^Edited by/)).textContent).toBe("Edited by Jane Doe");
    expect(screen.queryByRole("button", { name: "Edit texts" })).toBeNull();
    expect(screen.queryByRole("button", { name: /^Restore original/ })).toBeNull();
  });
});

describe("Score", () => {
  const V40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
  const V31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
  const LOW = V40.replace("PR:N", "PR:L");
  const at = "2026-12-11T09:00:00Z";
  /** What the API does with a change that it accepts. */
  const apply = (f: VulnerabilityDetail, body: ScoreBody, score = 8.7, by = jane) => {
    const key = body.cvss_version === "4.0" ? "v4_0" : "v3_1";
    const original = f.adjustments[key]?.original ?? f.cvss[key];
    if (body.vector === null) {
      f.cvss[key] = original;
      f.adjustments = {};
    } else {
      f.cvss[key] = { vector: body.vector, score, estimated: false, adjusted: true };
      f.adjustments = { ...f.adjustments, [key]: { original, user: by, at } };
    }
    return { status: 204 };
  };
  const start = (
    score: Parameters<typeof setup>[6] = apply,
    calculate?: Parameters<typeof setup>[7],
    p = project({ my_role: "analyst" }),
    overrides: Partial<VulnerabilityDetail> = {},
  ) => setup(p, vulnerability(), overrides, undefined, undefined, undefined, score, calculate);
  const open = async (...args: Parameters<typeof start>) => {
    const app = start(...args);
    await app.user.click(await screen.findByRole("button", { name: "Adjust vector…" }));
    return app;
  };
  const dialog = (version = "4.0") =>
    within(screen.getByRole("dialog", { name: `Adjust CVSS ${version} vector` }));
  const choose = (user: ReturnType<typeof setup>["user"], metric: RegExp, value: string) =>
    user.click(
      within(dialog().getByRole("group", { name: metric })).getByRole("radio", { name: value }),
    );
  const why = () => dialog().getByRole<HTMLTextAreaElement>("textbox");
  const saveButton = () => dialog().getByRole("button", { name: "Save adjustment" });
  const saved = (api: ReturnType<typeof setup>["api"]) =>
    api.calls.filter((c) => c.path.endsWith("/score")).map((c) => c.body);
  const body = (vector: string, justification: string, seen = V40) => ({
    cvss_version: "4.0",
    seen_vector: seen,
    vector,
    justification,
  });

  it("adjusts the vector and shows the original, who and when", async () => {
    const { api, user } = await open();
    expect(screen.getByRole("region", { name: "Score" }).textContent).toContain(
      "The project shows CVSS 4.0. Change it in Settings.",
    );
    expect(dialog().getAllByRole("group")).toHaveLength(11);
    expect(dialog().getAllByRole("radio", { checked: true })).toHaveLength(11);
    await choose(user, /^Privileges required/, "Low");
    expect(dialog().getByText(LOW)).toBeTruthy();
    expect(await dialog().findByText("8.7")).toBeTruthy();
    expect(dialog().getByText("High", { selector: "span" })).toBeTruthy();
    expect(dialog().getByText(/^Original:/).textContent).toBe(
      "Original: 9.3 Critical · CVSS:4.0/…/PR:N/… The original stays in the history.",
    );
    await user.type(why(), " Needs <b>a session</b> ");
    await user.click(saveButton());
    expect(await screen.findByText("Adjusted · original 9.3")).toBeTruthy();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(saved(api)).toEqual([body(LOW, "Needs <b>a session</b>")]);
    expect(card("CVSS").getByText(/^Adjusted by/).textContent).toBe(
      "Adjusted by Jane Doe · 11 Dec 2026 · Restore original",
    );
    // The projects' counts are read again.
    expect(api.calls.filter((c) => c.path === "/api/v1/projects").length).toBeGreaterThan(1);
  });

  it("uses the eight metrics of CVSS 3.1 when the project shows it", async () => {
    const { api, user } = await open(
      apply,
      undefined,
      project({ my_role: "analyst", cvss_version: "3.1" }),
    );
    const box = dialog("3.1");
    expect(box.getAllByRole("group")).toHaveLength(8);
    await user.click(
      within(box.getByRole("group", { name: /^Scope/ })).getByRole("radio", { name: "Changed" }),
    );
    await user.type(box.getByRole("textbox"), "x");
    await user.click(box.getByRole("button", { name: "Save adjustment" }));
    await screen.findByText("Adjusted · original 9.8");
    expect(saved(api)).toEqual([
      {
        cvss_version: "3.1",
        seen_vector: V31,
        vector: V31.replace("S:U", "S:C"),
        justification: "x",
      },
    ]);
  });

  it("needs a change and a justification", async () => {
    const { api, user } = await open();
    await user.click(saveButton());
    const alerts = () =>
      dialog()
        .getAllByRole("alert")
        .map((x) => x.textContent);
    expect(alerts()).toEqual([
      "Add a justification to save the adjustment.",
      "This is the vector it already has. Change a metric to save an adjustment.",
    ]);
    await choose(user, /^Privileges required/, "Low");
    await user.click(saveButton());
    expect(alerts()).toEqual(["Add a justification to save the adjustment."]);
    await user.type(why(), "x");
    expect(dialog().queryByRole("alert")).toBeNull();
    await user.clear(why());
    await user.click(why());
    await user.paste("a".repeat(2100));
    expect(dialog().getByText("2,000 / 2,000")).toBeTruthy();
    expect(saved(api)).toEqual([]);
  });

  it("sends back to Restore original for the original vector", async () => {
    const { api, user } = await open(apply, undefined, undefined, {
      cvss: {
        v3_1: { vector: V31, score: 9.8, estimated: false, adjusted: false },
        v4_0: { vector: LOW, score: 8.7, estimated: false, adjusted: true },
      },
      adjustments: {
        v4_0: {
          original: { vector: V40, score: 9.3, estimated: false, adjusted: false },
          user: jane,
          at,
        },
      },
    });
    await choose(user, /^Privileges required/, "None");
    await user.type(why(), "x");
    await user.click(saveButton());
    expect(dialog().getByRole("alert").textContent).toMatch(/^This is the original vector/);
    expect(saved(api)).toEqual([]);
  });

  it("never shows the score of another vector, and can save without one", async () => {
    let answers = 0;
    const { user } = await open(apply, (vector) => {
      answers += 1;
      return vector === V40
        ? { status: 200, body: { version: "4.0", vector, score: 9.3, severity: "critical" } }
        : { status: 500, body: { error: "internal error" } };
    });
    expect(await dialog().findByText("9.3")).toBeTruthy();
    await choose(user, /^Privileges required/, "Low");
    expect(dialog().queryByText("9.3")).toBeNull();
    expect(await dialog().findByText(/^The score could not be calculated/)).toBeTruthy();
    expect(answers).toBe(2);
    await user.type(why(), "x");
    await user.click(saveButton());
    expect(await screen.findByText("Adjusted · original 9.3")).toBeTruthy();
  });

  it("keeps what was chosen and written after a conflict", async () => {
    const theirs = V40.replace("AC:L", "AC:H");
    let first = true;
    const { api, user } = await open((f, b) => {
      if (!first) return apply(f, b);
      first = false;
      apply(f, { ...b, vector: theirs }, 9.2);
      return { status: 409, body: { error: "vector_changed" } };
    });
    await choose(user, /^Privileges required/, "Low");
    await user.type(why(), "Mine");
    await user.click(saveButton());
    expect((await dialog().findByText(/^The score changed to 9.2 Critical/)).textContent).toContain(
      theirs,
    );
    expect(why().value).toBe("Mine");
    expect(dialog().getByText(LOW)).toBeTruthy();
    await user.click(saveButton());
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(saved(api)).toEqual([body(LOW, "Mine"), body(LOW, "Mine", theirs)]);
  });

  it("cannot save once the project shows another version, but keeps the text", async () => {
    const p = project({ my_role: "analyst" });
    const { user } = await open(
      () => {
        p.cvss_version = "3.1";
        return { status: 409, body: { error: "cvss_version_changed" } };
      },
      undefined,
      p,
    );
    await choose(user, /^Privileges required/, "Low");
    await user.type(why(), "Mine");
    await user.click(saveButton());
    expect(await dialog().findByText(/^The project now shows CVSS 3.1/)).toBeTruthy();
    expect(why().value).toBe("Mine");
    expect(why().readOnly).toBe(true);
    expect(dialog().queryByRole("button", { name: "Save adjustment" })).toBeNull();
  });

  it("keeps the text when the project is archived meanwhile", async () => {
    const p = project({ my_role: "analyst" });
    const { user } = await open(
      () => {
        p.archived_at = "2026-12-20T10:00:00Z";
        return { status: 409, body: { error: "archived" } };
      },
      undefined,
      p,
    );
    await choose(user, /^Privileges required/, "Low");
    await user.type(why(), "Mine");
    await user.click(saveButton());
    expect(await dialog().findByText(/^You can no longer adjust this score/)).toBeTruthy();
    expect(why().value).toBe("Mine");
  });

  it("does not save twice when only the answer was lost", async () => {
    const { api, user } = await open((f, b) => {
      apply(f, b);
      return { status: 502 };
    });
    await choose(user, /^Privileges required/, "Low");
    await user.type(why(), "Mine");
    await user.click(saveButton());
    expect(await dialog().findByText(/^whisker did not confirm the change/)).toBeTruthy();
    await screen.findByText("Adjusted · original 9.3");
    expect(dialog().queryByText(/^The score changed/)).toBeNull();
    await user.click(saveButton());
    expect(dialog().getByText(/^This is the vector it already has/)).toBeTruthy();
    expect(saved(api)).toHaveLength(1);
  });

  const adjusted = (): Partial<VulnerabilityDetail> => ({
    cvss: {
      v3_1: { vector: V31, score: 9.8, estimated: false, adjusted: false },
      v4_0: { vector: LOW, score: 8.7, estimated: false, adjusted: true },
    },
    adjustments: {
      v4_0: {
        original: { vector: V40, score: 9.3, estimated: false, adjusted: false },
        user: jane,
        at,
      },
    },
  });
  const restore = { name: "Restore original score" };

  it("tells the user's own change from another one when an answer is lost", async () => {
    const theirs = V40.replace("AC:L", "AC:H");
    let first = true;
    const { api, user } = await open((f, b) => {
      if (!first) return apply(f, b);
      first = false;
      apply(f, { ...b, vector: theirs }, 9.2);
      return { status: 502 };
    });
    await choose(user, /^Privileges required/, "Low");
    await user.type(why(), "Mine");
    await user.click(saveButton());
    expect(await dialog().findByText(/^whisker did not confirm the change/)).toBeTruthy();
    expect(await dialog().findByText(/^The score changed to 9.2 Critical/)).toBeTruthy();
    await user.type(why(), "!");
    expect(dialog().queryByText(/^whisker did not confirm/)).toBeNull();
    expect(dialog().getByText(/^The score changed to 9.2 Critical/)).toBeTruthy();
    expect(saved(api)).toHaveLength(1);
  });

  it("does not take the user's own change for another one after an edit", async () => {
    const { user } = await open((f, b) => {
      apply(f, b);
      return { status: 502 };
    });
    await choose(user, /^Privileges required/, "Low");
    await user.type(why(), "Mine");
    await user.click(saveButton());
    await dialog().findByText(/^whisker did not confirm the change/);
    await user.type(why(), "!");
    await screen.findByText("Adjusted · original 9.3");
    expect(dialog().queryByText(/^The score changed/)).toBeNull();
  });

  it("says that a change was refused when what is read explains nothing", async () => {
    const { user } = await open(() => ({ status: 409, body: { error: "vector_changed" } }));
    await choose(user, /^Privileges required/, "Low");
    await user.type(why(), "Mine");
    await user.click(saveButton());
    expect(await dialog().findByText(/^Someone else changed the score/)).toBeTruthy();
  });

  it("stays open while it saves", async () => {
    const { user } = await open();
    await choose(user, /^Privileges required/, "Low");
    await user.type(why(), "Mine");
    let answer: (r: Response) => void = () => undefined;
    const real = globalThis.fetch;
    vi.stubGlobal("fetch", (...args: Parameters<typeof fetch>) =>
      (args[0] as Request).method === "POST"
        ? new Promise<Response>((resolve) => (answer = resolve))
        : real(...args),
    );
    await user.click(saveButton());
    expect(dialog().getByRole("button", { name: "Cancel" })).toHaveProperty("disabled", true);
    const cancel = new Event("cancel", { cancelable: true });
    fireEvent(screen.getByRole("dialog"), cancel);
    expect(cancel.defaultPrevented).toBe(true);
    expect(why().value).toBe("Mine");
    answer(new Response(null, { status: 204 }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  });

  it("restores the original after confirming", async () => {
    const { api, user } = start(apply, undefined, undefined, adjusted());
    await user.click(await screen.findByRole("button", restore));
    const box = within(screen.getByRole("dialog", { name: "Restore the original score?" }));
    expect(
      box.getByText(
        "Jane Doe's adjustment is replaced by the original score, 9.3 Critical. The adjustment stays in the history.",
      ),
    ).toBeTruthy();
    await user.click(box.getByRole("button", { name: "Restore original" }));
    await waitFor(() => expect(screen.queryByText(/^Adjusted · original/)).toBeNull());
    expect(saved(api)).toEqual([{ cvss_version: "4.0", seen_vector: LOW, vector: null }]);
  });

  it("does not restore over someone else's change", async () => {
    const { user } = start(
      (f, b) => {
        apply(f, { ...b, vector: V40.replace("AC:L", "AC:H") }, 9.2);
        return { status: 409, body: { error: "vector_changed" } };
      },
      undefined,
      undefined,
      adjusted(),
    );
    await user.click(await screen.findByRole("button", restore));
    const box = within(screen.getByRole("dialog"));
    await user.click(box.getByRole("button", { name: "Restore original" }));
    expect(await box.findByText(/^The score has changed meanwhile/)).toBeTruthy();
    expect(box.getByRole("button", { name: "Restore original" })).toHaveProperty("disabled", true);
  });

  it("marks the version that is not shown", async () => {
    start(apply, undefined, project({ cvss_version: "3.1" }), adjusted());
    await screen.findByRole("region", { name: "CVSS" });
    expect(card("CVSS").getByText("8.7").parentElement?.textContent).toBe("CVSS 4.0 8.7 adj.");
    expect(screen.queryByText(/^Adjusted · original/)).toBeNull();
  });

  it.each([
    ["a Viewer", { my_role: "viewer" as const }],
    ["an archived project", { archived_at: "2026-12-20T10:00:00Z" }],
  ])("is read-only for %s", async (_, p) => {
    start(apply, undefined, project(p), adjusted());
    const panel = within(await screen.findByRole("region", { name: "Score" }));
    expect(panel.getByText("8.7")).toBeTruthy();
    expect(panel.queryByRole("button")).toBeNull();
    expect(card("CVSS").getByText(/^Adjusted by/).textContent).toBe(
      "Adjusted by Jane Doe · 11 Dec 2026",
    );
  });
});
