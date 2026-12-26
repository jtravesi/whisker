// Test user fixtures for component tests (shapes from docs/api/openapi.yaml).
import type { LoginTest } from "../features/logintests/format.ts";
import type { SavedCredential, TestUser, TestUserSummary } from "../features/testusers/format.ts";

export const TEST_USER_ID = "7a1c2b1e-0000-4000-8000-0000000000e1";

export const credential = (kind: SavedCredential["kind"], name?: string): SavedCredential => ({
  kind,
  ...(name === undefined ? {} : { name }),
  set_by: "jdoe",
  set_at: "2026-12-03T10:00:00Z",
});

export function testUser(overrides: Partial<TestUser> = {}): TestUser {
  return {
    id: TEST_USER_ID,
    name: "Customer",
    method: "login_page",
    settings: {
      username: "test-customer-01",
      login_page: { url: "https://staging.example.com/login" },
    },
    credentials: [credential("password")],
    credentials_readable: true,
    version: 3,
    created_by: "jdoe",
    created_at: "2026-12-03T10:00:00Z",
    updated_at: "2026-12-03T10:00:00Z",
    ...overrides,
  };
}

/** It in the list of its target, with its login test passed. */
export function testUserSummary(overrides: Partial<TestUserSummary> = {}): TestUserSummary {
  return {
    id: TEST_USER_ID,
    name: "Customer",
    method: "login_page",
    version: 3,
    credentials_readable: true,
    last_login_test: { status: "passed", by: "srivera", at: "2026-12-04T10:14:18Z" },
    ...overrides,
  };
}

export function loginTest(overrides: Partial<LoginTest> = {}): LoginTest {
  return {
    id: "7a1c2b1e-0000-4000-8000-0000000000f1",
    status: "passed",
    started_by: "srivera",
    created_at: "2026-12-04T10:13:50Z",
    started_at: "2026-12-04T10:14:00Z",
    finished_at: "2026-12-04T10:14:18Z",
    time_limit_seconds: 180,
    steps: [
      { step: "open_page", state: "done", milliseconds: 1200 },
      { step: "username", state: "done", milliseconds: 400 },
      { step: "password", state: "done", milliseconds: 600 },
      { step: "check_session", state: "done", milliseconds: 2100 },
    ],
    needed_requests: [],
    has_picture: false,
    ...overrides,
  };
}
