import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { setSession } from "../api/client.ts";
import { fakeApi } from "../test/fakeApi.ts";
import { check } from "../test/filters.ts";
import { project, PROJECT_ID, regularUser } from "../test/projects.ts";
import { renderApp } from "../test/render.tsx";
import { scan, SCAN_ID } from "../test/scans.ts";

afterEach(() => {
  setSession(null);
  vi.unstubAllGlobals();
});

const shop = project();
const old = project({
  id: "7a1c2b1e-0000-4000-8000-0000000000a3",
  name: "a-old",
  archived_at: "2026-12-10T10:00:00Z",
});
const billing = project({ id: "7a1c2b1e-0000-4000-8000-0000000000a2", name: "billing-api" });
const JDOE = { id: "6f1c2b1e-0000-4000-8000-000000000002", username: "jdoe" };
const in_ = (p: typeof shop, s = scan()) => ({
  ...s,
  project_id: p.id,
  project: { id: p.id, name: p.name },
});
const all = [
  in_(shop),
  in_(billing, scan({ id: "5c1c2b1e-0000-4000-8000-0000000000c7", number: 7 })),
];

function setup(
  search = "",
  { scans = all, extra = {} }: { scans?: typeof all; extra?: Parameters<typeof fakeApi>[0] } = {},
) {
  const api = fakeApi({
    "GET /api/v1/auth/me": () => ({ status: 200, body: regularUser }),
    "GET /api/v1/projects": () => ({ status: 200, body: { projects: [old, billing, shop] } }),
    "GET /api/v1/scans": (req) => {
      const q = new URL(req.url).searchParams;
      const of = q.get("project_id");
      const some = scans.filter(
        (x) =>
          (!of || x.project.id === of) &&
          (!q.has("status") || q.getAll("status").includes(x.status)),
      );
      return {
        status: 200,
        body: {
          scans: some,
          total: some.length,
          projects: new Set(some.map((x) => x.project.id)).size,
          launchers: scans.length ? [JDOE] : [],
        },
      };
    },
    ...extra,
  });
  return { api, ...renderApp(`/scans${search}`), user: userEvent.setup() };
}

const asked = (api: ReturnType<typeof fakeApi>) =>
  api.calls.filter((c) => c.path === "/api/v1/scans").map((c) => c.search);

describe("AllScansPage", () => {
  it("lists the scans of every project, with their project", async () => {
    setup();
    const table = within(await screen.findByRole("table"));
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("Scans");
    const nav = within(screen.getByRole("navigation", { name: "Main" }));
    expect(nav.getByRole("link", { name: "Scans" }).getAttribute("aria-current")).toBe("page");
    expect(table.getAllByRole("columnheader").map((h) => h.textContent)).toEqual([
      "Scan",
      "Status",
      "Mode",
      "Project",
      "Tools",
      "Input · test user",
      "Launched by",
      "Started · duration",
      "Findings",
    ]);
    expect(table.getByRole("link", { name: "#13" }).getAttribute("href")).toBe(
      `/projects/acme-webshop/scans/${SCAN_ID}`,
    );
    expect(table.getByRole("link", { name: "billing-api" }).getAttribute("href")).toBe(
      "/projects/billing-api",
    );
    expect(screen.getByText("Showing 1–2 of 2 scans in 2 projects · newest first")).toBeTruthy();
    // Scans are launched from a project.
    expect(screen.queryByRole("button", { name: "New scan" })).toBeNull();
  });

  it("filters by project, status and launcher from the URL and the controls", async () => {
    const { user, api, router } = setup(`?project=acme-webshop&launched_by=${JDOE.id}`);
    await screen.findByText("Showing 1–1 of 1 scans in 1 project · newest first");
    expect(asked(api)).toEqual([
      `?limit=50&offset=0&launched_by=${JDOE.id}&project_id=${PROJECT_ID}`,
    ]);
    const projects = screen.getByRole("combobox", { name: "Project" }) as HTMLSelectElement;
    expect([...projects.options].map((o) => o.textContent)).toEqual([
      "All projects",
      "billing-api",
      "acme-webshop",
      "a-old (archived)",
    ]);
    // Another project has other people.
    await user.selectOptions(projects, "billing-api");
    expect(router.state.location.search).toBe("?project=billing-api");
    await screen.findByRole("link", { name: "#7" });
    await check(user, "Status", "Queued");
    expect(await screen.findByText("No scans match these filters")).toBeTruthy();
    expect(router.state.location.search).toBe("?project=billing-api&status=queued");
    await user.click(screen.getByRole("button", { name: "Clear filters" }));
    await screen.findByText("Showing 1–2 of 2 scans in 2 projects · newest first");
    expect(router.state.location.search).toBe("");
  });

  it("keeps the launcher in the filter while the list loads, and when it fails", async () => {
    let reply: { status: number; body: unknown } | null = null;
    let release = () => {};
    const { user, router } = setup(`?launched_by=${JDOE.id}`, {
      extra: {
        "GET /api/v1/scans": async () => {
          if (!reply) await new Promise<void>((resolve) => (release = resolve));
          return reply ?? { status: 500, body: {} };
        },
      },
    });
    const by = async () =>
      (await screen.findByRole<HTMLSelectElement>("combobox", { name: "Launched by" }))
        .selectedOptions[0]?.textContent;
    expect(await by()).toBe("…");
    reply = {
      status: 200,
      body: { scans: all, total: 60, projects: 2, launchers: [JDOE] },
    };
    release();
    await screen.findByRole("table");
    expect(await by()).toBe("jdoe");
    // The next page of the same list still knows the name.
    reply = null;
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(router.state.location.search).toBe(`?launched_by=${JDOE.id}&page=2`);
    expect(await by()).toBe("jdoe");
    release();
    await screen.findByText("The scans could not be loaded. Reload the page to try again.");
    expect(await by()).toBe("…");
    await user.selectOptions(screen.getByRole("combobox", { name: "Launched by" }), "Anyone");
    expect(router.state.location.search).toBe("");
  });

  it("names someone from a link who launched none of the scans", async () => {
    setup("?launched_by=6f1c2b1e-0000-4000-8000-0000000000ff");
    await screen.findByRole("table");
    const by = screen.getByRole("combobox", { name: "Launched by" }) as HTMLSelectElement;
    expect(by.selectedOptions[0]?.textContent).toBe("Unknown user");
  });

  it("says so when the project does not exist, and asks for no scans", async () => {
    const { api } = setup("?project=nope");
    expect(
      await screen.findByText(/This project does not exist, or you do not have access to it\./),
    ).toBeTruthy();
    expect(screen.getByRole("link", { name: "Show all projects" }).getAttribute("href")).toBe(
      "/scans",
    );
    expect(asked(api)).toEqual([]);
  });

  it("explains an empty page and a failed load", async () => {
    const { unmount } = setup("", { scans: [] });
    expect(await screen.findByText("No scans yet")).toBeTruthy();
    unmount();
    setup("", { extra: { "GET /api/v1/scans": () => ({ status: 500, body: { error: "x" } }) } });
    await waitFor(() =>
      expect(
        screen.getByText("The scans could not be loaded. Reload the page to try again."),
      ).toBeTruthy(),
    );
  });
});
