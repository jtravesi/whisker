// Project fixtures for component tests (shapes from docs/api/openapi.yaml).
import { beforeAll } from "vitest";

import type { Member, Project } from "../features/projects/format.ts";
import { adminUser } from "./fakeApi.ts";

export const PROJECT_ID = "7a1c2b1e-0000-4000-8000-0000000000a1";

export function project(overrides: Partial<Project> = {}): Project {
  return {
    id: PROJECT_ID,
    name: "acme-webshop",
    description: "Node.js web shop",
    report_language: "en",
    cvss_version: "4.0",
    created_at: "2026-12-02T10:00:00Z",
    created_by: { id: adminUser.id, username: "jdoe" },
    member_count: 2,
    my_role: "manager",
    ...overrides,
  };
}

let n = 0;
export function member(
  username: string,
  displayName: string,
  role: Member["role"],
  overrides: Partial<Member> = {},
): Member {
  n += 1;
  return {
    user: {
      id: `6f1c2b1e-0000-4000-8000-${String(100 + n).padStart(12, "0")}`,
      username,
      display_name: displayName,
    },
    role,
    status: "active",
    added_at: "2026-12-02T10:00:00Z",
    ...overrides,
  };
}

export const regularUser = { ...adminUser, global_role: "user" as const, mfa_enabled: false };

/** jsdom lacks the <dialog> modal API. */
export function stubDialogs() {
  beforeAll(() => {
    HTMLDialogElement.prototype.showModal = function () {
      this.setAttribute("open", "");
    };
    HTMLDialogElement.prototype.close = function () {
      this.removeAttribute("open");
    };
  });
}
