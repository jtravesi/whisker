import { expect, test } from "@playwright/test";

import { blackBox, newPage, openAsAdmin, sender } from "./helpers.ts";

// Starts a real scan of the test application (tests/targets/shop), which
// scope-gateway reaches as this computer. It runs while the next files do
// their tests, and users-shop.spec.ts checks how it ended.
test("a scan of a target starts through the API", async ({ browser }) => {
  const page = await newPage(browser);
  await openAsAdmin(page);
  const send = await sender(page);

  const project = await send<{ id: string }>("POST", "/api/v1/projects", 201, { name: "shop" });
  const base = `/api/v1/projects/${project.id}`;
  const target = await send<{ id: string; version: number }>("POST", `${base}/targets`, 201, {
    name: "shop",
    start_url: "http://localhost:8000/",
    hosts: [{ host: "localhost", port: 8000 }],
    allowed_paths: [],
    excluded_paths: ["/logout"],
    max_requests_per_second: 50,
    accept_invalid_certificates: false,
  });
  const launch = { mode: "black_box", target_id: target.id, tools: ["zap"] };

  // Neither the authorisation nor the address are there yet.
  expect(await send("POST", `${base}/scans`, 409, launch)).toEqual({
    error: "target_not_authorised",
  });
  const authorisation = { version: target.version, reference: "Our own test application" };
  await send("POST", `${base}/targets/${target.id}/authorisations`, 201, authorisation);
  expect(await send("POST", `${base}/scans`, 409, launch)).toEqual({
    error: "address_not_approved",
  });
  const { pending } = await send<{ pending: { id: string }[] }>(
    "GET",
    `/api/v1/private-addresses?target_id=${target.id}`,
    200,
  );
  for (const { id } of pending) await send("POST", `/api/v1/private-addresses/${id}/approve`, 200);

  const scan = await send<{ id: string }>("POST", `${base}/scans`, 201, launch);
  blackBox.project = project.id;
  blackBox.scan = scan.id;
  expect(await send("DELETE", `${base}/targets/${target.id}`, 409)).toEqual({
    error: "target_in_use",
  });
  await page.context().close();
});
