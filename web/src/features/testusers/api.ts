// Queries for the test users of a target (F-008). The API decides what each
// role may see and change, and never returns a credential.

import { useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../../api/client.ts";
import type { TestUser, TestUserSummary } from "./format.ts";

const KEY = ["test-users"] as const;

/** The test users of a target: name and method. */
export function useTestUsers(projectId: string, targetId: string) {
  return useQuery({
    queryKey: [...KEY, projectId, targetId],
    queryFn: async (): Promise<TestUserSummary[]> => {
      const { data, response } = await api.GET(
        "/api/v1/projects/{projectId}/targets/{targetId}/test-users",
        { params: { path: { projectId, targetId } } },
      );
      if (!data) throw new Error(`GET test users failed: ${response.status}`);
      return data.test_users;
    },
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
    queryKey: [...KEY, projectId, targetId, testUserId],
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
  return () => qc.invalidateQueries({ queryKey: KEY });
}
