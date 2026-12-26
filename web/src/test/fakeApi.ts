// Minimal fake of the API for component tests: routes by method + path.
import { vi } from "vitest";

type Reply = { status: number; body?: unknown };
type Handler = (req: Request, body: unknown) => Reply | Promise<Reply>;

export function fakeApi(routes: Record<string, Handler>) {
  const calls: { method: string; path: string; search: string; body: unknown; headers: Headers }[] =
    [];
  const fetchMock = vi.fn(async (req: Request) => {
    const path = new URL(req.url).pathname;
    const text = await req.text();
    const body: unknown = text ? JSON.parse(text) : undefined;
    calls.push({
      method: req.method,
      path,
      search: new URL(req.url).search,
      body,
      headers: req.headers,
    });
    const handler = routes[`${req.method} ${path}`];
    const reply = handler
      ? await handler(req, body)
      : { status: 404, body: { error: "not found" } };
    return reply.body === undefined
      ? new Response(null, { status: reply.status })
      : Response.json(reply.body, { status: reply.status });
  });
  vi.stubGlobal("fetch", fetchMock);
  return { calls, fetchMock };
}

export const adminUser = {
  id: "6f1c2b1e-0000-4000-8000-000000000001",
  username: "jose",
  display_name: "Jose",
  global_role: "admin" as "admin" | "user",
  mfa_enabled: true,
  restrictions: [] as ("mfa_enrollment" | "password_change")[],
  csrf_token: "csrf-1",
  source_url: undefined as string | undefined,
};
