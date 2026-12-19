// Typed API client generated from docs/api/openapi.yaml (src/api/schema.gen.ts).
// Same-origin only: the web container proxies /api to the api service.

import createClient, { type ClientOptions } from "openapi-fetch";

import type { paths } from "./schema.gen.ts";

export type ApiClient = ReturnType<typeof createApiClient>;

export function createApiClient(options: ClientOptions = {}) {
  return createClient<paths>({
    baseUrl: window.location.origin,
    credentials: "same-origin",
    ...options,
  });
}

export const api = createApiClient();
