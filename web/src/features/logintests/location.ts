// How other pages lead to the login test of a test user, on its target's page.

import type { TestUserPath } from "./api.ts";

export const LOGIN_TEST_PARAM = "login-test";

/** The target's page with the login test open. */
export const loginTestPage = (projectName: string, p: Omit<TestUserPath, "projectId">) =>
  `/projects/${projectName}/targets/${p.targetId}?${LOGIN_TEST_PARAM}=${p.testUserId}`;

/** Why the test of a test user that was just saved did not start. */
export function loginTestError(state: unknown): string {
  return typeof state === "object" && state !== null && "loginTestError" in state
    ? String(state.loginTestError)
    : "";
}
