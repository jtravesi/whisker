import { describe, expect, it, vi } from "vitest";

import { createApiClient } from "./client.ts";

describe("api client", () => {
  it("calls the health endpoint on the same origin and returns typed data", async () => {
    const fetchMock = vi.fn<(req: Request) => Promise<Response>>(async () =>
      Response.json({ status: "ok" }),
    );
    const client = createApiClient({ fetch: fetchMock });

    const { data, error } = await client.GET("/api/v1/health");

    expect(error).toBeUndefined();
    expect(data?.status).toBe("ok");
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const request = fetchMock.mock.calls[0]?.[0];
    expect(request?.url).toBe(`${window.location.origin}/api/v1/health`);
    expect(request?.credentials).toBe("same-origin");
  });
});
