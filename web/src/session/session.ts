// Session state from GET /auth/me (TanStack Query). The user's
// restrictions decide which screens are reachable (see routes.tsx).

import { useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";

import { api, setSession } from "../api/client.ts";
import type { components } from "../api/schema.gen.ts";

export type CurrentUser = components["schemas"]["CurrentUser"];

export const ME_KEY = ["me"] as const;
const LAST_USERNAME_KEY = "whisker.lastUsername";

async function fetchMe(): Promise<CurrentUser | null> {
  const { data, response } = await api.GET("/api/v1/auth/me");
  if (response.status === 401) {
    setSession(null);
    return null;
  }
  if (!data) throw new Error(`GET /auth/me failed: ${response.status}`);
  setSession(data.csrf_token);
  return data;
}

export function useCurrentUser() {
  return useQuery({ queryKey: ME_KEY, queryFn: fetchMe, staleTime: 60_000, retry: false });
}

/** Stores the user returned by a successful sign-in. */
export function signedIn(qc: QueryClient, user: CurrentUser): void {
  setSession(user.csrf_token);
  rememberUsername(user.username);
  qc.setQueryData(ME_KEY, user);
}

/**
 * Forgets everything about the session in this tab. The "me" query is set
 * to null rather than removed, so mounted guards see the change at once.
 */
export function signedOut(qc: QueryClient): void {
  setSession(null);
  qc.setQueryData(ME_KEY, null);
  qc.removeQueries({ predicate: (q) => q.queryKey[0] !== ME_KEY[0] });
}

/**
 * Signs out. The tab forgets the session only once the server has ended it
 * (204, or 401 when it was already gone): if the request fails, the cookie
 * is still valid, so the app keeps showing the session and the user can
 * retry, instead of appearing signed out while still signed in.
 */
export function useLogout() {
  const qc = useQueryClient();
  return async (): Promise<boolean> => {
    try {
      const { response } = await api.POST("/api/v1/auth/logout");
      if (response.status !== 204 && response.status !== 401) return false;
    } catch {
      return false;
    }
    signedOut(qc);
    return true;
  };
}

// Set when a signed-in session stops being valid, so the guard that reacts
// to the missing user sends it to the sign-in page with the notice. Cleared
// by the sign-in page once shown.
let sessionExpired = false;

export function markSessionExpired(): void {
  sessionExpired = true;
}

export function clearSessionExpired(): void {
  sessionExpired = false;
}

/** Where a user in this state belongs. */
export function homeFor(user: CurrentUser | null | undefined): string {
  if (!user) return sessionExpired ? "/login?expired=1" : "/login";
  if (user.restrictions.includes("password_change")) return "/setup/password";
  if (user.restrictions.includes("mfa_enrollment")) return "/setup/mfa";
  // The projects list is the home page until the Dashboard exists.
  return "/projects";
}

// The sign-in page keeps the username after a session expires (design:
// LoginStates "Session expired"). sessionStorage is per tab and optional.
export function rememberUsername(username: string): void {
  try {
    window.sessionStorage.setItem(LAST_USERNAME_KEY, username);
  } catch {
    // ignore
  }
}

export function lastUsername(): string {
  try {
    return window.sessionStorage.getItem(LAST_USERNAME_KEY) ?? "";
  } catch {
    return "";
  }
}

export function initials(user: Pick<CurrentUser, "display_name" | "username">): string {
  const [first, second] = user.display_name.trim().split(/\s+/).filter(Boolean);
  if (first && second) return (first.charAt(0) + second.charAt(0)).toUpperCase();
  return (first ?? user.username).slice(0, 2).toUpperCase();
}
