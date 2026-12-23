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
  triage: (f: VulnerabilityDetail) => { status: number; body?: unknown } = () => ({ status: 204 }),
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
    expect(screen.getByText("Confidence").previousElementSibling?.textContent).toBe("Fixed");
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
    setup(project(), vulnerability(), {
      history: [
        { kind: "comment", at, user: { ...jane, display_name: "" }, comment: "One\nTwo" },
        { kind: "status", at, scan, from_status: "confirmed", to_status: "fixed" },
        { kind: "status", at, user: jane, from_status: "open", to_status: "confirmed" },
        { kind: "found", at, scan: { id: FIRST_SCAN_ID, number: 9 } },
      ],
      history_total: 130,
    });
    const region = within(await screen.findByRole("region", { name: "History" }));
    expect(region.getAllByRole("listitem").map((l) => l.textContent)).toEqual([
      "JDjdoe added a comment11 Dec 2026“One\nTwo”",
      "Wwhisker changed status Confirmed → Fixed in scan #1311 Dec 2026",
      "JDJane Doe changed status Open → Confirmed11 Dec 2026",
      "Wwhisker found in scan #911 Dec 2026",
    ]);
    expect(region.getByText("Showing the newest 4 of 130.")).toBeTruthy();
  });
});
