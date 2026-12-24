import { expect, test, type APIResponse, type Page } from "@playwright/test";

import { admin, createUser, firstSignIn, newPage, signIn, watchCsp } from "./helpers.ts";

// Targets have no screens yet, so this goes through the API with the real
// scope-gateway. The name portal.internal.example.com only exists in its
// container (docker-compose.e2e.yml). Runs last, with its own project.
test.describe.configure({ mode: "serial", timeout: 120_000 });
watchCsp();

let adminPage: Page;
let taniaPage: Page;

type Target = { id: string; version: number; hosts: { status: string; approval?: string }[] };
type Address = { id: string; address: string; host: string; port: number };

async function send(
  page: Page,
  method: string,
  path: string,
  data?: unknown,
): Promise<APIResponse> {
  const me = (await (await page.request.get("/api/v1/auth/me")).json()) as { csrf_token: string };
  return page.request.fetch(`/api/v1${path}`, {
    method,
    headers: { "X-CSRF-Token": me.csrf_token },
    data,
  });
}

const target = (name: string, host: string, port: number) => ({
  name,
  start_url: `http://${host}:${port}/`,
  hosts: [{ host, port }],
  allowed_paths: [],
  excluded_paths: ["/logout"],
  max_requests_per_second: 10,
  accept_invalid_certificates: false,
});

test.beforeAll(async ({ browser }) => {
  adminPage = await newPage(browser);
  taniaPage = await newPage(browser);
  await signIn(adminPage, admin.username, admin.password, admin.app);
  await expect(adminPage).toHaveURL(/\/dashboard$/);
  await firstSignIn(taniaPage, "tania", await createUser(adminPage, "tania", "Tania Gil"));
});

test("a private address waits for an admin, and some can never be used", async () => {
  const created = await send(taniaPage, "POST", "/projects", { name: "intranet" });
  expect(created.status(), await created.text()).toBe(201);
  const project = `/projects/${((await created.json()) as { id: string }).id}`;

  const res = await send(
    taniaPage,
    "POST",
    `${project}/targets`,
    target("portal", "portal.internal.example.com", 8080),
  );
  expect(res.status(), await res.text()).toBe(201);
  // The Manager learns that it is private, not which address it has.
  expect(await res.text()).not.toContain("10.20.4.15");
  const portal = (await res.json()) as Target;
  expect(portal.hosts).toMatchObject([{ status: "private", approval: "pending" }]);

  // Loopback, metadata, and a service of whisker's own by its name.
  for (const host of ["127.0.0.1", "169.254.169.254", "localhost", "scope-gateway"]) {
    const refused = await send(taniaPage, "POST", `${project}/targets`, target(host, host, 80));
    expect(refused.status(), host).toBe(400);
    expect(await refused.json()).toMatchObject({
      fields: [{ field: "hosts", index: 0, reason: "address_not_allowed" }],
    });
  }

  expect((await send(taniaPage, "GET", "/private-addresses")).status()).toBe(403);
  const list = (await (await send(adminPage, "GET", "/private-addresses")).json()) as {
    pending: Address[];
  };
  expect(list.pending).toMatchObject([
    { address: "10.20.4.15", host: "portal.internal.example.com", port: 8080 },
  ]);
  const approve = `/private-addresses/${list.pending[0]?.id}/approve`;
  expect((await send(taniaPage, "POST", approve)).status()).toBe(403);
  expect((await send(adminPage, "POST", approve)).status()).toBe(200);

  const after = await send(taniaPage, "GET", `${project}/targets/${portal.id}`);
  expect(((await after.json()) as Target).hosts).toMatchObject([
    { status: "private", approval: "approved" },
  ]);
});
