// Test user fixtures for component tests (shapes from docs/api/openapi.yaml).
import type { SavedCredential, TestUser } from "../features/testusers/format.ts";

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
