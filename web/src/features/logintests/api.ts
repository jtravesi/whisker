// The login test of a test user (F-008). Managers and Analysts start, read
// and cancel it; everyone sees its result in the list of test users.

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback } from "react";

import { api } from "../../api/client.ts";
import { errorCode } from "../projects/format.ts";
import { TEST_USERS_KEY } from "../testusers/api.ts";
import { isActive, loginTestErrorText, type LoginTest } from "./format.ts";

const POLL_MS = 1000;
const LOGIN_TEST =
  "/api/v1/projects/{projectId}/targets/{targetId}/test-users/{testUserId}/login-test";

export interface TestUserPath {
  projectId: string;
  targetId: string;
  testUserId: string;
}

const keyOf = (p: TestUserPath) => ["login-test", p.projectId, p.targetId, p.testUserId] as const;

/** The last login test, or null when the test user is not tested. */
export function useLoginTest(path: TestUserPath) {
  return useQuery({
    queryKey: keyOf(path),
    queryFn: async (): Promise<LoginTest | null> => {
      const { data, response } = await api.GET(LOGIN_TEST, { params: { path } });
      if (response.status === 404) return null;
      if (!data) throw new Error(`GET login test failed: ${response.status}`);
      return data;
    },
    refetchInterval: (q) => (q.state.data && isActive(q.state.data.status) ? POLL_MS : false),
    // The next panel does not start with the result of an earlier test.
    gcTime: 0,
  });
}

/** Reads the login test and the list of test users again. */
export function useRefreshLoginTests() {
  const qc = useQueryClient();
  return useCallback(
    () =>
      Promise.all([
        qc.invalidateQueries({ queryKey: ["login-test"] }),
        qc.invalidateQueries({ queryKey: TEST_USERS_KEY }),
      ]),
    [qc],
  );
}

const NOT_STARTED = "The login test did not start. Check your connection and try again.";

/** Starts a login test. It returns why it did not start, or nothing. */
export async function startLoginTest(path: TestUserPath): Promise<string> {
  try {
    const { error, response } = await api.POST(LOGIN_TEST, { params: { path } });
    // One that waits or runs is as good as a new one.
    if (response.ok || errorCode(error) === "login_test_active") return "";
    return loginTestErrorText(error, NOT_STARTED);
  } catch {
    return NOT_STARTED;
  }
}

const NOT_CANCELLED = "The login test was not cancelled. Check your connection and try again.";

/** Cancels it. It returns whether there is no test any more, and what went wrong. */
export async function cancelLoginTest(
  path: TestUserPath,
): Promise<{ gone: boolean; error: string }> {
  try {
    const { error, response } = await api.DELETE(LOGIN_TEST, { params: { path } });
    if (response.ok || response.status === 404) return { gone: true, error: "" };
    // It ended just before: there is a result to see.
    if (errorCode(error) === "login_test_finished") return { gone: false, error: "" };
    return { gone: false, error: loginTestErrorText(error, NOT_CANCELLED) };
  } catch {
    return { gone: false, error: NOT_CANCELLED };
  }
}

/** The picture of the last page. The test is in the URL so that a new one is asked for. */
export const pictureUrl = (p: TestUserPath, test: string) =>
  `/api/v1/projects/${p.projectId}/targets/${p.targetId}/test-users/${p.testUserId}/login-test/picture?test=${test}`;
