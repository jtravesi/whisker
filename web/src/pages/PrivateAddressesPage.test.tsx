import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { setSession } from "../api/client.ts";
import type { PrivateAddress } from "../features/targets/format.ts";
import { adminUser, fakeApi } from "../test/fakeApi.ts";
import { regularUser, stubDialogs } from "../test/projects.ts";
import { renderApp } from "../test/render.tsx";
import { address, jane } from "../test/targets.ts";

stubDialogs();

afterEach(() => {
  setSession(null);
  vi.unstubAllGlobals();
});

const LIST = "/api/v1/private-addresses";
const waiting = address();
const lab = address({
  id: "d2",
  address: "10.8.1.30",
  host: "lab.internal.example.com",
  port: 80,
  status: "approved",
  decided_by: jane,
  decided_at: "2026-12-05T10:00:00Z",
});

function setup(
  lists: { pending: PrivateAddress[]; approved: PrivateAddress[] },
  extra: Parameters<typeof fakeApi>[0] = {},
  path = "/users/private-addresses",
  me: typeof adminUser = adminUser,
) {
  const api = fakeApi({
    "GET /api/v1/auth/me": () => ({ status: 200, body: me }),
    [`GET ${LIST}`]: () => ({
      status: 200,
      body: {
        ...lists,
        pending_total: lists.pending.length,
        approved_total: lists.approved.length,
      },
    }),
    ...extra,
  });
  return { api, ...renderApp(path), user: userEvent.setup() };
}

describe("PrivateAddressesPage", () => {
  it("lists what waits and what is approved, and counts what waits", async () => {
    setup({ pending: [waiting], approved: [lab] });
    const pending = within(await screen.findByRole("table", { name: "Waiting for approval" }));
    for (const text of ["10.20.4.15", "portal.internal.example.com:8080", "acme-webshop", "jdoe"])
      expect(pending.getByText(text)).toBeTruthy();
    const approved = within(screen.getByRole("table", { name: "Approved addresses" }));
    expect(approved.getByText("10.8.1.30")).toBeTruthy();
    expect(screen.getByRole("link", { name: /Users.*1 private address waiting/ })).toBeTruthy();
    expect(screen.getByRole("link", { name: /Private addresses.*\(1 pending\)/ })).toBeTruthy();
  });

  it("says which one is the computer where whisker runs", async () => {
    const here = address({
      host: "localhost",
      port: 3000,
      address: "127.0.0.1",
      this_computer: true,
    });
    const { user } = setup({ pending: [here], approved: [] });
    expect(await screen.findByText("This computer")).toBeTruthy();
    expect(screen.queryByText("127.0.0.1")).toBeNull();
    await user.click(
      screen.getByRole("button", { name: "Approve this computer (localhost:3000)" }),
    );
    const dialog = within(
      screen.getByRole("dialog", { name: "Approve this computer (localhost:3000)?" }),
    );
    expect(dialog.getByText(/what listens on this port of it/)).toBeTruthy();
    expect(dialog.queryByText(/later resolves/)).toBeNull();
  });

  it("explains the empty lists and shows no count", async () => {
    setup({ pending: [], approved: [] });
    expect(await screen.findByText("No requests")).toBeTruthy();
    expect(screen.getByText("No approved addresses")).toBeTruthy();
    expect(screen.getByRole("link", { name: "Private addresses" })).toBeTruthy();
  });

  it.each([
    ["Approve", "Approve address", "approve", undefined],
    ["Refuse", "Refuse", "refuse", { reason: "Not a test system" }],
  ])("%s", async (action, confirm, path, body) => {
    const lists = { pending: [waiting], approved: [] as PrivateAddress[] };
    const { api, user } = setup(lists, {
      [`POST ${LIST}/${waiting.id}/${path}`]: () => {
        lists.pending = [];
        return { status: 200, body: waiting };
      },
    });
    await user.click(await screen.findByRole("button", { name: `${action} 10.20.4.15` }));
    const dialog = within(screen.getByRole("dialog", { name: `${action} 10.20.4.15?` }));
    if (body) await user.type(dialog.getByRole("textbox"), " Not a{Enter}test system ");
    await user.click(dialog.getByRole("button", { name: confirm }));
    expect(await screen.findByText("No requests")).toBeTruthy();
    expect(api.calls.find((c) => c.method === "POST")?.body).toEqual(body);
  });

  it("revokes, and says when someone else decided first", async () => {
    let status = 409;
    const { api, user } = setup(
      { pending: [], approved: [lab] },
      {
        [`POST ${LIST}/${lab.id}/revoke`]: () =>
          status === 409
            ? { status, body: { error: "address_changed" } }
            : { status, body: { ...lab, status: "revoked" } },
      },
    );
    await user.click(await screen.findByRole("button", { name: "Revoke 10.8.1.30" }));
    const dialog = within(screen.getByRole("dialog"));
    await user.click(dialog.getByRole("button", { name: "Revoke" }));
    expect(await dialog.findByText(/Someone else decided/)).toBeTruthy();
    status = 200;
    await user.click(dialog.getByRole("button", { name: "Revoke" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(api.calls.filter((c) => c.method === "POST")).toHaveLength(2);
  });

  it("pages each list on its own", async () => {
    const { api, user } = setup(
      { pending: [], approved: [] },
      {
        [`GET ${LIST}`]: (req) => {
          const second = new URL(req.url).searchParams.get("offset") === "200";
          const n = second ? 1 : 200;
          const approved = Array.from({ length: n }, (_, i) => ({
            ...lab,
            id: `${second}-${i}`,
            address: second ? "10.9.9.9" : `10.8.0.${i}`,
          }));
          return {
            status: 200,
            body: {
              pending: second ? [] : [waiting],
              pending_total: 1,
              approved,
              approved_total: 201,
            },
          };
        },
      },
    );
    expect(await screen.findByText("Showing 1–200 of 201 · newest first")).toBeTruthy();
    expect(api.calls.filter((c) => c.path === LIST)).toHaveLength(1);
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(await screen.findByText("10.9.9.9")).toBeTruthy();
    expect(screen.getByText("Showing 201–201 of 201 · newest first")).toBeTruthy();
    expect(screen.getByText("10.20.4.15")).toBeTruthy();
  });
});

describe("Dashboard notice", () => {
  it("tells admins what waits, and asks nothing for the others", async () => {
    const { unmount } = setup({ pending: [waiting, lab], approved: [] }, {}, "/dashboard");
    expect(await screen.findByText("2 private addresses wait for approval.")).toBeTruthy();
    expect(screen.getByRole("link", { name: /Review in Users/ })).toBeTruthy();
    unmount();
    const { api } = setup({ pending: [waiting], approved: [] }, {}, "/dashboard", regularUser);
    expect(await screen.findByRole("heading", { name: "Dashboard" })).toBeTruthy();
    expect(screen.queryByText(/for approval/)).toBeNull();
    expect(api.calls.some((c) => c.path === LIST)).toBe(false);
  });
});
