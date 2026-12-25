import { expect, test } from "@playwright/test";

import { blackBox, newPage, openAsAdmin, sender, watchCsp } from "./helpers.ts";

// Signs in for real to the test application (tests/targets/shop), next to the
// scan that users-black-box.spec.ts started. Its password is no secret.
watchCsp();

const right = 'Cor&rect "h0rse" +1%';
const mistaken = "Not-The-Right-One-7";

interface LoginTest {
  id: string;
  status: string;
  reason?: string;
  steps: { step: string; state: string }[];
  needed_requests: { method: string; url: string }[];
  has_picture: boolean;
}

test("a login test says why it fails, and passes with the right password", async ({ browser }) => {
  test.setTimeout(240_000);
  const page = await newPage(browser);
  await openAsAdmin(page);
  const send = await sender(page);
  const targets = `/api/v1/projects/${blackBox.project}/targets`;
  const { targets: found } = await send<{ targets: { id: string }[] }>("GET", targets, 200);
  const users = `${targets}/${found[0]?.id ?? ""}/test-users`;
  const input = {
    name: "Customer",
    method: "login_page",
    settings: { username: "e2e-customer", login_page: { url: "http://localhost:8000/login" } },
  };
  const user = await send<{ id: string; version: number }>("POST", users, 201, {
    ...input,
    credentials: { password: mistaken },
  });
  const one = `${users}/${user.id}`;
  const loginTest = `${one}/login-test`;
  const lastResult = async () => {
    const list = await send<{ test_users: { last_login_test?: { status: string } }[] }>(
      "GET",
      users,
      200,
    );
    return list.test_users[0]?.last_login_test?.status;
  };
  const ended = async () => {
    await expect
      .poll(async () => (await send<LoginTest>("GET", loginTest, 200)).status, {
        timeout: 100_000,
        intervals: [500],
      })
      .not.toMatch(/queued|running/);
    return send<LoginTest>("GET", loginTest, 200);
  };

  await send("GET", loginTest, 404);
  await send("POST", loginTest, 201);
  expect(await send("POST", loginTest, 409)).toEqual({ error: "login_test_active" });
  const failed = await ended();
  expect(failed, JSON.stringify(failed)).toMatchObject({
    status: "failed",
    reason: "credentials_refused",
    has_picture: true,
  });
  expect(JSON.stringify(failed)).not.toContain(mistaken);
  expect(await lastResult()).toBe("failed");
  const picture = await page.request.get(`${loginTest}/picture`);
  expect(picture.headers()["content-type"]).toBe("image/png");
  expect((await picture.body()).subarray(1, 4).toString()).toBe("PNG");

  // Another password: what was tested is not there any more.
  await send("PUT", one, 200, {
    ...input,
    version: user.version,
    credentials: { password: right },
  });
  await send("GET", loginTest, 404);
  await send("GET", `${loginTest}/picture`, 404);
  await send("POST", loginTest, 201);
  const passed = await ended();
  expect(passed, JSON.stringify(passed)).toMatchObject({ status: "passed", has_picture: false });
  expect(passed.needed_requests).toEqual([{ method: "POST", url: "http://localhost:8000/login" }]);
  expect(await lastResult()).toBe("passed");

  // Cancelled while its browser runs: as if it had never been tested.
  await send("POST", loginTest, 201);
  await expect
    .poll(async () => (await send<LoginTest>("GET", loginTest, 200)).status, { timeout: 30_000 })
    .toBe("running");
  await send("DELETE", loginTest, 204);
  await send("GET", loginTest, 404);
  expect(await lastResult()).toBeUndefined();

  await send("DELETE", one, 204);
  await page.context().close();
});
