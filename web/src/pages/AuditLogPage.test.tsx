import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { setSession } from "../api/client.ts";
import { actionLabel, formatLastLogin } from "../features/users/format.ts";
import { adminUser, fakeApi } from "../test/fakeApi.ts";
import { renderApp } from "../test/render.tsx";

afterEach(() => {
  setSession(null);
  vi.unstubAllGlobals();
});

function event(id: number, extra: Record<string, unknown> = {}) {
  return {
    id,
    at: "2026-12-19T21:38:04.123Z",
    action: "login",
    outcome: "success",
    details: {},
    ...extra,
  };
}

describe("audit labels", () => {
  it("follows the design wording", () => {
    expect(actionLabel({ action: "login", details: {} })).toBe("Sign-in");
    expect(actionLabel({ action: "role_changed", details: { from: "user", to: "admin" } })).toBe(
      "Role changed: User → Admin",
    );
    expect(actionLabel({ action: "something_new", details: {} })).toBe("something_new");
  });

  it("names the project of project events", () => {
    const project = { id: "7a1c2b1e-0000-4000-8000-0000000000a1", name: "acme-webshop" };
    expect(actionLabel({ action: "project_created", details: {}, project })).toBe(
      "Project created: acme-webshop",
    );
    expect(actionLabel({ action: "member_added", details: { role: "viewer" }, project })).toBe(
      "Member added to acme-webshop as Viewer",
    );
    expect(
      actionLabel({
        action: "member_role_changed",
        details: { from: "analyst", to: "manager" },
        project,
      }),
    ).toBe("Member role changed in acme-webshop: Analyst → Manager");
    expect(actionLabel({ action: "member_removed", details: { role: "analyst" }, project })).toBe(
      "Member removed from acme-webshop",
    );
    expect(actionLabel({ action: "project_deleted", details: {} })).toBe("Project deleted");
  });

  it("names the target and the private address", () => {
    const project = { id: "7a1c2b1e-0000-4000-8000-0000000000a1", name: "acme-webshop" };
    const details = { target_name: "portal", fields: ["hosts"] };
    expect(
      actionLabel({
        action: "test_user_deleted",
        details: { target_name: "staging-shop", test_user_name: "Customer" },
        project,
      }),
    ).toBe("Test user deleted in acme-webshop: Customer (staging-shop)");
    const tested = { target_name: "staging-shop", test_user_name: "Customer" };
    expect(actionLabel({ action: "login_test_started", details: tested, project })).toBe(
      "Login test started in acme-webshop: Customer (staging-shop)",
    );
    expect(
      actionLabel({
        action: "login_test_finished",
        details: { ...tested, result: "not_confirmed" },
        project,
      }),
    ).toBe("Login test finished in acme-webshop: Customer (staging-shop), not confirmed");
    expect(actionLabel({ action: "target_updated", details, project })).toBe(
      "Target updated in acme-webshop: portal",
    );
    expect(
      actionLabel({
        action: "private_address_approved",
        details: { ...details, host: "portal.example", port: 8080, address: "10.20.4.15" },
        project,
      }),
    ).toBe("Private address approved in acme-webshop: portal, 10.20.4.15 (portal.example:8080)");
    expect(
      actionLabel({
        action: "private_address_requested",
        details: { ...details, host: "localhost", port: 3000, address: "127.0.0.1" },
        project,
      }),
    ).toBe("Private address requested in acme-webshop: portal, this computer (localhost:3000)");
  });

  it("labels triage events", () => {
    const project = { id: "7a1c2b1e-0000-4000-8000-0000000000a1", name: "acme-webshop" };
    const details = { from: "open", to: "accepted-risk", vulnerability_id: "x" };
    expect(actionLabel({ action: "vulnerability_status_changed", details, project })).toBe(
      "Finding status changed in acme-webshop: Open → Accepted risk",
    );
    expect(actionLabel({ action: "vulnerability_commented", details: {}, project })).toBe(
      "Finding commented in acme-webshop",
    );
    expect(
      actionLabel({
        action: "vulnerability_texts_edited",
        details: { texts: ["title", "reproduction"] },
        project,
      }),
    ).toBe("Finding texts edited in acme-webshop: Title, Reproduction steps");
    expect(
      actionLabel({ action: "vulnerability_texts_restored", details: { texts: "x" }, project }),
    ).toBe("Finding texts restored in acme-webshop");
    expect(
      actionLabel({
        action: "vulnerability_score_adjusted",
        details: { cvss_version: "4.0", from: 9.3, to: 5 },
        project,
      }),
    ).toBe("Finding score adjusted in acme-webshop: CVSS 4.0 9.3 → 5.0");
    expect(
      actionLabel({ action: "vulnerability_score_restored", details: { from: "x" }, project }),
    ).toBe("Finding score restored in acme-webshop");
  });

  it("labels code upload events", () => {
    const project = { id: "7a1c2b1e-0000-4000-8000-0000000000a1", name: "acme-webshop" };
    expect(
      actionLabel({
        action: "code_uploaded",
        details: { file_name: "app.zip", size: 10 },
        project,
      }),
    ).toBe("Code uploaded to acme-webshop: app.zip");
    expect(
      actionLabel({ action: "upload_rejected", details: {}, reason: "too_large", project }),
    ).toBe("Upload rejected in acme-webshop: Too large");
    expect(
      actionLabel({ action: "upload_rejected", details: {}, reason: "unsupported", project }),
    ).toBe("Upload rejected in acme-webshop: Unsupported or corrupt archive");
    expect(actionLabel({ action: "upload_rejected", details: {}, reason: "other", project })).toBe(
      "Upload rejected in acme-webshop",
    );
    expect(actionLabel({ action: "code_deleted", details: { via: "retention" }, project })).toBe(
      "Code deleted from acme-webshop",
    );
  });

  it("labels scan events with the scan number", () => {
    const project = { id: "7a1c2b1e-0000-4000-8000-0000000000a1", name: "acme-webshop" };
    expect(actionLabel({ action: "scan_launched", details: { number: 13 }, project })).toBe(
      "Scan launched in acme-webshop: #13",
    );
    expect(actionLabel({ action: "scan_cancelled", details: { number: 13 }, project })).toBe(
      "Scan cancelled in acme-webshop: #13",
    );
    expect(actionLabel({ action: "scan_cancelled", details: {}, project })).toBe(
      "Scan cancelled in acme-webshop",
    );
  });

  it("shows audit times in UTC whatever offset the API uses", async () => {
    const { formatUtc } = await import("../features/users/format.ts");
    expect(formatUtc("2026-12-19T22:38:04+01:00")).toBe("2026-12-19 21:38:04");
    expect(formatUtc("2026-12-19T21:38:04.123Z")).toBe("2026-12-19 21:38:04");
  });

  it("formats last login relative to today", () => {
    const now = new Date(2026, 11, 19, 22, 0);
    expect(formatLastLogin(new Date(2026, 11, 19, 21, 38).toISOString(), now)).toBe("Today 21:38");
    expect(formatLastLogin(new Date(2026, 11, 18, 10, 15).toISOString(), now)).toBe(
      "Yesterday 10:15",
    );
    expect(formatLastLogin(new Date(2026, 10, 12, 9, 0).toISOString(), now)).toBe("12 Nov 2026");
    expect(formatLastLogin(undefined, now)).toBe("Never");
  });
});

describe("AuditLogPage", () => {
  it("shows events, the total and pages with before_id", async () => {
    const page1 = Array.from({ length: 50 }, (_, i) => event(120 - i));
    const page2 = [
      event(70, {
        action: "role_changed",
        outcome: "success",
        details: { from: "user", to: "admin" },
        actor: { id: adminUser.id, username: "jose" },
        target: { id: adminUser.id, username: "lucas" },
        client_ip: "192.0.2.14",
      }),
      event(69, { outcome: "failure", reason: "bad_password" }),
    ];
    const api = fakeApi({
      "GET /api/v1/auth/me": () => ({ status: 200, body: adminUser }),
      "GET /api/v1/users": () => ({ status: 200, body: { users: [] } }),
      "GET /api/v1/audit-events": (req) => {
        const before = new URL(req.url).searchParams.get("before_id");
        return before === "71"
          ? { status: 200, body: { events: page2, total: 52 } }
          : { status: 200, body: { events: page1, total: 52, next_before_id: 71 } };
      },
    });
    renderApp("/users/audit");
    const user = userEvent.setup();

    expect(await screen.findByText("Showing 1–50 of 52 events")).toBeTruthy();
    expect(screen.getAllByText("2026-12-19 21:38:04")).toHaveLength(50);
    expect(api.calls.some((c) => c.path === "/api/v1/audit-events")).toBe(true);

    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(await screen.findByText("Showing 51–52 of 52 events")).toBeTruthy();
    expect(screen.getByText("Role changed: User → Admin")).toBeTruthy();
    expect(screen.getByText("Failed")).toBeTruthy();
    expect(screen.getByText("192.0.2.14")).toBeTruthy();
    expect((screen.getByRole("button", { name: "Next" }) as HTMLButtonElement).disabled).toBe(true);

    await user.click(screen.getByRole("button", { name: "Previous" }));
    await waitFor(() => expect(screen.getByText("Showing 1–50 of 52 events")).toBeTruthy());
  });

  it("sends the filters and the date range", async () => {
    const urls: URL[] = [];
    fakeApi({
      "GET /api/v1/auth/me": () => ({ status: 200, body: adminUser }),
      "GET /api/v1/users": () => ({ status: 200, body: { users: [] } }),
      "GET /api/v1/audit-events": (req) => {
        urls.push(new URL(req.url));
        return { status: 200, body: { events: [], total: 0 } };
      },
    });
    renderApp("/users/audit");
    const user = userEvent.setup();
    await screen.findByText("Showing 0 of 0 events");
    expect(urls[0]?.searchParams.get("from")).not.toBeNull(); // last 7 days by default
    expect(urls[0]?.searchParams.get("to")).not.toBeNull(); // snapshot upper bound
    await user.selectOptions(screen.getByLabelText("Action"), "password_reset");
    await user.selectOptions(screen.getByLabelText("Date"), "all");
    await waitFor(() => {
      const last = urls.at(-1);
      expect(last?.searchParams.get("action")).toBe("password_reset");
      expect(last?.searchParams.get("from")).toBeNull();
    });
  });
});
