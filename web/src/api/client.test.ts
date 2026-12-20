import { afterEach, describe, expect, it, vi } from "vitest";

import { createApiClient, setSession, setSessionExpiredHandler } from "./client.ts";

afterEach(() => {
  setSession(null);
  setSessionExpiredHandler(null);
  vi.unstubAllGlobals();
});

function stubFetch(status = 200) {
  const fetchMock = vi.fn(async (_req: Request) =>
    status === 204 ? new Response(null, { status }) : Response.json({ status: "ok" }, { status }),
  );
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

describe("api client", () => {
  it("calls the API on the same origin and returns typed data", async () => {
    const fetchMock = stubFetch();
    const { data } = await createApiClient().GET("/api/v1/health");
    expect(data?.status).toBe("ok");
    const request = fetchMock.mock.calls[0]?.[0];
    expect(request?.url).toBe(`${window.location.origin}/api/v1/health`);
    expect(request?.credentials).toBe("same-origin");
  });

  it("adds the CSRF token to state-changing requests only", async () => {
    const fetchMock = stubFetch(204);
    setSession("csrf-123");
    const client = createApiClient();
    await client.GET("/api/v1/health");
    await client.POST("/api/v1/auth/logout");
    const [get, post] = fetchMock.mock.calls.map((c) => c[0]);
    expect(get?.headers.get("X-CSRF-Token")).toBeNull();
    expect(post?.headers.get("X-CSRF-Token")).toBe("csrf-123");
  });

  it("reports an expired session on 401 after being signed in", async () => {
    stubFetch(401);
    const expired = vi.fn();
    setSessionExpiredHandler(expired);
    const client = createApiClient();

    await client.GET("/api/v1/auth/me"); // never signed in: not an expiry
    expect(expired).not.toHaveBeenCalled();

    setSession("csrf-123");
    await client.POST("/api/v1/auth/login", { body: { username: "a", password: "b" } });
    expect(expired).not.toHaveBeenCalled(); // a failed login is not an expiry

    await client.GET("/api/v1/auth/me");
    expect(expired).toHaveBeenCalledTimes(1);
  });
});
