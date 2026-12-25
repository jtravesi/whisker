// Target fixtures for component tests (shapes from docs/api/openapi.yaml).
import type { HostState, PrivateAddress, Target } from "../features/targets/format.ts";
import { PROJECT_ID } from "./projects.ts";

export const TARGET_ID = "7a1c2b1e-0000-4000-8000-0000000000b1";
export const jane = { id: "6f1c2b1e-0000-4000-8000-000000000201", username: "jdoe" };

export function host(name: string, port = 443, extra: Partial<HostState> = {}): HostState {
  return { host: name, port, status: "public", this_computer: false, ...extra };
}

export function privateHost(approval: NonNullable<HostState["approval"]>, refusal_reason = "") {
  return host("portal.internal.example.com", 8080, {
    status: "private",
    approval,
    ...(refusal_reason ? { refusal_reason } : {}),
  });
}

export function target(overrides: Partial<Target> = {}): Target {
  return {
    id: TARGET_ID,
    name: "staging-shop",
    start_url: "https://staging.example.com/",
    hosts: [host("staging.example.com"), host("api.staging.example.com")],
    sign_in_hosts: [],
    allowed_paths: [],
    excluded_paths: ["/logout"],
    max_requests_per_second: 10,
    accept_invalid_certificates: false,
    version: 1,
    authorisation_state: "not_recorded",
    created_by: jane,
    created_at: "2026-12-02T10:00:00Z",
    updated_at: "2026-12-02T10:00:00Z",
    ...overrides,
  };
}

export function authorisation(
  overrides: Partial<NonNullable<Target["authorisation"]>> = {},
): NonNullable<Target["authorisation"]> {
  return {
    id: "7a1c2b1e-0000-4000-8000-0000000000c1",
    scope: {
      hosts: [{ host: "staging.example.com", port: 443 }],
      sign_in_hosts: [],
      allowed_paths: [],
      excluded_paths: ["/logout"],
    },
    reference: "Contract ACME-2027-014",
    recorded_by: jane,
    recorded_at: "2026-12-03T17:40:00Z",
    ...overrides,
  };
}

export function address(overrides: Partial<PrivateAddress> = {}): PrivateAddress {
  return {
    id: "7a1c2b1e-0000-4000-8000-0000000000d1",
    project: { id: PROJECT_ID, name: "acme-webshop" },
    target: { id: TARGET_ID, name: "intranet-portal" },
    host: "portal.internal.example.com",
    port: 8080,
    sign_in: false,
    address: "10.20.4.15",
    this_computer: false,
    status: "pending",
    requested_by: jane,
    requested_at: "2026-12-04T09:12:00Z",
    ...overrides,
  };
}
