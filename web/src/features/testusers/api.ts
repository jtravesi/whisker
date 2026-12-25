// Queries for the test users of a target (F-008). The API decides what each
// role may see and change, and never returns a credential.

import { useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../../api/client.ts";
import { isActive } from "../logintests/format.ts";
import type { TestUser, TestUserSummary } from "./format.ts";

export const TEST_USERS_KEY = ["test-users"] as const;
const POLL_MS = 3000;

/** The test users of a target: name, method and last login test. */
export function useTestUsers(projectId: string, targetId: string, enabled = true) {
  return useQuery({
    queryKey: [...TEST_USERS_KEY, projectId, targetId],
    queryFn: async (): Promise<TestUserSummary[]> => {
      const { data, response } = await api.GET(
        "/api/v1/projects/{projectId}/targets/{targetId}/test-users",
        { params: { path: { projectId, targetId } } },
      );
      if (!data) throw new Error(`GET test users failed: ${response.status}`);
      return data.test_users;
    },
    enabled,
    // While one of them is being tested, to see how it ends. Not while a scan
    // uses it, which can take hours: that would keep an idle session alive
    // (SEC-23). It is read again when the window gets the focus.
    refetchOnWindowFocus: "always",
    refetchInterval: (q) =>
      q.state.data?.some((u) => u.last_login_test && isActive(u.last_login_test.status))
        ? POLL_MS
        : false,
  });
}

/** A test user with its settings, for Managers. Null when it does not exist. */
export function useTestUser(
  projectId: string,
  targetId: string,
  testUserId: string,
  enabled: boolean,
) {
  return useQuery({
    queryKey: [...TEST_USERS_KEY, projectId, targetId, testUserId],
    queryFn: () => getTestUser(projectId, targetId, testUserId),
    enabled,
  });
}

export async function getTestUser(
  projectId: string,
  targetId: string,
  testUserId: string,
): Promise<TestUser | null> {
  const { data, response } = await api.GET(
    "/api/v1/projects/{projectId}/targets/{targetId}/test-users/{testUserId}",
    { params: { path: { projectId, targetId, testUserId } } },
  );
  if (data) return data;
  // 400: what the URL has is not an id.
  if (response.status === 404 || response.status === 400) return null;
  throw new Error(`GET test user failed: ${response.status}`);
}

export function useRefreshTestUsers() {
  const qc = useQueryClient();
  return () => qc.invalidateQueries({ queryKey: TEST_USERS_KEY });
}
