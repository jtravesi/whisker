// Typed API client generated from docs/api/openapi.yaml (src/api/schema.gen.ts).
// Same-origin only: the web container proxies /api to the api service.
//
// Middleware adds the session's CSRF token to state-changing requests
// (SEC-24) and reports an expired session when an authenticated call gets
// 401, so the app can return to the sign-in page.

import createClient, { type ClientOptions, type Middleware } from "openapi-fetch";

import type { paths } from "./schema.gen.ts";

export type ApiClient = ReturnType<typeof createApiClient>;

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

let csrfToken: string | null = null;
let hadSession = false;
let onSessionExpired: (() => void) | null = null;

/** Called whenever the API returns the current user (login, me). */
export function setSession(token: string | null): void {
  csrfToken = token;
  hadSession = token !== null;
}

/** Registers what to do when a signed-in session stops being valid. */
export function setSessionExpiredHandler(handler: (() => void) | null): void {
  onSessionExpired = handler;
}

export const sessionMiddleware: Middleware = {
  onRequest({ request }) {
    if (csrfToken && !SAFE_METHODS.has(request.method)) {
      request.headers.set("X-CSRF-Token", csrfToken);
    }
    return request;
  },
  onResponse({ request, response }) {
    const isLogin = new URL(request.url).pathname === "/api/v1/auth/login";
    if (response.status === 401 && !isLogin && hadSession) {
      setSession(null);
      onSessionExpired?.();
    }
    return response;
  },
};

export function createApiClient(options: ClientOptions = {}) {
  const client = createClient<paths>({
    baseUrl: window.location.origin,
    credentials: "same-origin",
    // Resolved at call time so tests can stub the global fetch.
    fetch: (input: Request) => globalThis.fetch(input),
    ...options,
  });
  client.use(sessionMiddleware);
  return client;
}

export const api = createApiClient();
