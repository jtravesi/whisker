import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { setSession } from "../../api/client.ts";
import type { components } from "../../api/schema.gen.ts";
import { fakeApi } from "../../test/fakeApi.ts";
import { project, PROJECT_ID, regularUser, stubDialogs } from "../../test/projects.ts";
import { renderApp } from "../../test/render.tsx";
import { job, scan, SCAN_ID, secretsJob } from "../../test/scans.ts";
import type { CodeRoutes, ScanRoute } from "./format.ts";

type ScanRouteList = components["schemas"]["ScanRouteList"];

stubDialogs();

afterEach(() => {
  setSession(null);
  vi.unstubAllGlobals();
});

const route = (n: number, overrides: Partial<ScanRoute> = {}): ScanRoute => ({
  method: "GET",
  path: `/api/products/${n}`,
  path_hidden: false,
  file: "src/routes/products.js",
  line: n,
  parameters: [],
  ...overrides,
});

const base = `/api/v1/projects/${PROJECT_ID}/scans/${SCAN_ID}`;

/** The page of a scan with these routes, and what was asked for. */
function setup(
  routes: CodeRoutes | undefined,
  answer: (query: URLSearchParams) => ScanRouteList | null = () => null,
) {
  const asked: string[] = [];
  const p = project();
  fakeApi({
    "GET /api/v1/auth/me": () => ({ status: 200, body: regularUser }),
    "GET /api/v1/projects": () => ({ status: 200, body: { projects: [p] } }),
    [`GET ${base}`]: () => ({ status: 200, body: scan({ jobs: [job({ routes }), secretsJob()] }) }),
    [`GET ${base}/routes`]: (req) => {
      const query = new URL(req.url).searchParams;
      asked.push(query.toString());
      const body = answer(query);
      return body ? { status: 200, body } : { status: 500, body: { error: "internal" } };
    },
  });
  renderApp(`/projects/${p.name}/scans/${SCAN_ID}`);
  return { asked, user: userEvent.setup() };
}

const card = async () => within(await screen.findByRole("region", { name: "Opengrep" }));

async function open(user: ReturnType<typeof userEvent.setup>) {
  await user.click((await card()).getByRole("button", { name: "View routes" }));
  return within(screen.getByRole("dialog", { name: "Routes in the code" }));
}

describe("routes of the code", () => {
  it("lists them by pages, with a filter", async () => {
    const all = [
      route(1),
      route(2, { path: "`/api/${v}/<b>orders</b>`", unresolved_reason: "path" }),
      route(3, {
        path: "/admin (router from @acme/admin)",
        method: "USE",
        unresolved_reason: "code",
      }),
      route(4, { unresolved_reason: "router" }),
      route(5, { path: "", path_hidden: true }),
      ...Array.from({ length: 7 }, (_, i) => route(i + 6)),
    ];
    const { asked, user } = setup({ total: 6012, resolved: 6009, partial: false }, (q) => {
      const resolved = q.get("resolved");
      const some = all.filter(
        (r) => resolved === null || (resolved === "true") === !r.unresolved_reason,
      );
      const from = Number(q.get("offset"));
      return { routes: some.slice(from, from + 10), total: some.length, state: "available" };
    });
    const box = await card();
    expect(box.getByText(/in the code/).textContent).toBe(
      "6,012 routes in the code · 6,009 resolved",
    );
    const panel = await open(user);
    expect(panel.getByText("Scan #13 · Opengrep · Express")).toBeTruthy();
    await panel.findByText("/api/products/1");
    const rows = panel.getAllByRole("row").slice(1);
    expect(rows).toHaveLength(10);
    expect(
      rows.slice(0, 5).map((r) =>
        within(r)
          .getAllByRole("cell")
          .map((c) => c.textContent),
      ),
    ).toEqual([
      ["GET", "/api/products/1", "src/routes/products.js:1", "Resolved"],
      [
        "GET",
        "`/api/${v}/<b>orders</b>`",
        "src/routes/products.js:2",
        "Not resolvedThe path is not a fixed text",
      ],
      [
        "USE",
        "/admin (router from @acme/admin)",
        "src/routes/products.js:3",
        "Not resolvedIts code is not in the upload",
      ],
      [
        "GET",
        "/api/products/4",
        "src/routes/products.js:4",
        "Not resolvedThe code does not say where its router is used",
      ],
      ["GET", "Hidden: this path has a secret", "src/routes/products.js:5", "Resolved"],
    ]);
    expect(panel.queryByRole("link")).toBeNull();
    expect(panel.getByTitle("src/routes/products.js:1")).toBeTruthy();
    expect(panel.getByText("6,009 resolved · 3 not resolved")).toBeTruthy();
    expect(panel.getByText("Showing 1–10 of 12 routes · 6,000 more are not kept")).toBeTruthy();

    await user.click(panel.getByRole("button", { name: "Next" }));
    await panel.findByText("Showing 11–12 of 12 routes · 6,000 more are not kept");
    expect(panel.getByRole<HTMLButtonElement>("button", { name: "Next" }).disabled).toBe(true);
    await user.selectOptions(panel.getByLabelText("Show"), "Not resolved");
    await panel.findByText("Showing 1–3 of 3 routes");
    await user.selectOptions(panel.getByLabelText("Show"), "Resolved");
    await panel.findByText("Showing 1–9 of 9 routes");
    expect(asked).toEqual([
      "limit=10&offset=0",
      "limit=10&offset=10",
      "limit=10&offset=0&resolved=false",
      "limit=10&offset=0&resolved=true",
    ]);
    await user.click(panel.getByRole("button", { name: "Close panel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  });

  it("says why there is no list", async () => {
    for (const [state, text] of [
      ["deleted", "The routes were deleted with the code of this scan."],
      ["pending", /^The routes appear when this scan has looked for secrets/],
    ] as const) {
      const { user } = setup({ total: 3, resolved: 3, partial: false }, () => ({
        routes: [],
        total: 0,
        state,
      }));
      const panel = await open(user);
      expect(await panel.findByText(text)).toBeTruthy();
      expect(panel.queryByRole("table")).toBeNull();
      document.body.replaceChildren();
      vi.unstubAllGlobals();
    }
  });

  it("says when they cannot be loaded", async () => {
    const { user } = setup({ total: 3, resolved: 3, partial: false });
    const panel = await open(user);
    expect(await panel.findByText(/^The routes could not be loaded/)).toBeTruthy();
  });

  it("says when the code has none, and when it was not all read", async () => {
    const { asked, user } = setup({ total: 0, resolved: 0, partial: true });
    const box = await card();
    expect(box.getByText(/in the code/).textContent).toBe("0 routes in the code");
    expect(box.getByText(/was not read for its routes/)).toBeTruthy();
    const panel = await open(user);
    expect(panel.getByText("No Express routes found in the code.")).toBeTruthy();
    expect(asked).toEqual([]);
  });

  it("says nothing of code without JavaScript", async () => {
    setup(undefined);
    expect((await card()).queryByText(/route/)).toBeNull();
  });
});
