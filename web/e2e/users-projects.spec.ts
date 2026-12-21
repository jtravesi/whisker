import { expect, test, type Browser, type Page } from "@playwright/test";

import { admin, shot, signIn, watchCsp } from "./helpers.ts";

// Runs after users-admin.spec.ts (alphabetical order, one worker, one
// stack). Nora creates a project and manages it; Omar is added as a
// Viewer; the admin, who is not a member, sees it too. Each person uses a
// separate browser context.
test.describe.configure({ mode: "serial", timeout: 120_000 });
watchCsp();

let adminPage: Page;
let noraPage: Page;
let omarPage: Page;

async function newPage(browser: Browser): Promise<Page> {
  return (await browser.newContext({ baseURL: "http://localhost:8080" })).newPage();
}

/** The admin creates a user through the API; returns the temporary password. */
async function createUser(username: string, displayName: string): Promise<string> {
  const me = (await (await adminPage.request.get("/api/v1/auth/me")).json()) as {
    csrf_token: string;
  };
  const res = await adminPage.request.post("/api/v1/users", {
    headers: { "X-CSRF-Token": me.csrf_token },
    data: { username, display_name: displayName, global_role: "user" },
  });
  expect(res.status(), await res.text()).toBe(201);
  return ((await res.json()) as { temporary_password: string }).temporary_password;
}

/** First sign-in: the temporary password is replaced, then the app opens. */
async function firstSignIn(page: Page, username: string, temporary: string) {
  await signIn(page, username, temporary);
  await expect(page).toHaveURL(/\/setup\/password$/);
  const password = `${username} has a long password`;
  await page.getByLabel("Temporary password").fill(temporary);
  await page.getByLabel("New password", { exact: true }).fill(password);
  await page.getByLabel("Confirm new password").fill(password);
  await page.getByRole("button", { name: "Change password and continue" }).click();
  await expect(page).toHaveURL(/\/projects$/);
}

function memberRow(page: Page, name: string) {
  return page.getByRole("row").filter({ has: page.getByText(name, { exact: true }) });
}

test.beforeAll(async ({ browser }) => {
  adminPage = await newPage(browser);
  noraPage = await newPage(browser);
  omarPage = await newPage(browser);
  await signIn(adminPage, admin.username, admin.password, admin.app);
  await expect(adminPage).toHaveURL(/\/projects$/);
});

test("a user with no projects creates one and becomes its Manager", async () => {
  await firstSignIn(noraPage, "nora", await createUser("nora", "Nora Vidal"));
  await expect(noraPage.getByText("No projects yet")).toBeVisible();
  await shot(noraPage, "projects-empty");

  await noraPage.getByRole("button", { name: "New project" }).first().click();
  const form = noraPage.getByRole("form", { name: "New project" });
  await expect(form.getByText("You become the first Manager of this project.")).toBeVisible();
  await form.getByLabel("Name").fill("Acme Webshop");
  await form.getByRole("button", { name: "Create project" }).click();
  await expect(form.getByText("Use 3–64 lowercase letters, digits or hyphens.")).toBeVisible();
  await shot(noraPage, "projects-new-error");

  await form.getByLabel("Name").fill("acme-webshop");
  await form.getByLabel("Description").fill("Node.js web shop");
  await form.getByRole("button", { name: "Create project" }).click();
  await expect(noraPage).toHaveURL(/\/projects\/acme-webshop\/members$/);
  await expect(noraPage.getByRole("heading", { level: 1, name: "acme-webshop" })).toBeVisible();

  // The only Manager cannot be demoted or removed.
  await noraPage.getByRole("button", { name: "Actions for Nora Vidal" }).click();
  await expect(
    noraPage.getByRole("menu").getByText("A project needs at least one Manager."),
  ).toHaveCount(2);
  await shot(noraPage, "project-members-last-manager");
  await noraPage.keyboard.press("Escape");
});

test("the Manager adds a Viewer, who sees the project read-only", async () => {
  const temporary = await createUser("omar", "Omar Ruiz");
  const search = noraPage.getByRole("combobox", { name: "User" });
  await search.fill("o");
  await expect(noraPage.getByText("Type at least 2 characters.")).toBeVisible();
  await search.fill("omar");
  const list = noraPage.getByRole("listbox");
  await expect(list.getByText("1 of 1 matches · up to 10 shown")).toBeVisible();
  await shot(noraPage, "project-members-search");
  await list.getByText("Omar Ruiz").click();
  await noraPage.getByLabel("Role", { exact: true }).selectOption("viewer");
  await noraPage.getByRole("button", { name: "Add", exact: true }).click();
  await expect(memberRow(noraPage, "Omar Ruiz")).toContainText("Viewer");
  await expect(noraPage.getByText("2 members")).toBeVisible();

  await firstSignIn(omarPage, "omar", temporary);
  const row = omarPage.getByRole("row").filter({ hasText: "acme-webshop" });
  await expect(row).toContainText("Viewer");
  await expect(row).toContainText("No scans yet");
  await shot(omarPage, "projects-list-viewer");
  await row.getByRole("link", { name: "acme-webshop" }).click();
  await expect(omarPage).toHaveURL(/\/projects\/acme-webshop\/members$/);
  await expect(omarPage.getByRole("form", { name: "Add member" })).toHaveCount(0);
  await expect(omarPage.getByRole("button", { name: /Actions for/ })).toHaveCount(0);
  await omarPage.getByRole("link", { name: "Settings" }).click();
  await expect(
    omarPage.getByText("Only Managers and admins can change these settings."),
  ).toBeVisible();
  await expect(omarPage.getByText("Danger zone")).toHaveCount(0);
  await shot(omarPage, "project-settings-viewer");
});

test("renaming changes the project URL", async () => {
  await noraPage.getByRole("link", { name: "Settings" }).click();
  const form = noraPage.getByRole("form", { name: "Project settings" });
  await form.getByLabel("Name").fill("acme-store");
  await form.getByLabel("Report language").selectOption("es");
  await form.getByRole("button", { name: "Save changes" }).click();
  await expect(noraPage).toHaveURL(/\/projects\/acme-store\/settings$/);
  await expect(noraPage.getByText("Settings saved.")).toBeVisible();
  await shot(noraPage, "project-settings-saved");
});

test("an admin who is not a member sees every project", async () => {
  await adminPage.reload();
  await expect(adminPage.getByText("Admins see every project")).toBeVisible();
  const row = adminPage.getByRole("row").filter({ hasText: "acme-store" });
  await expect(row).toContainText("Admin");
  await expect(row).toContainText("Not a member");
  await shot(adminPage, "projects-list-admin");
  await row.getByRole("link", { name: "acme-store" }).click();
  await expect(adminPage.getByRole("form", { name: "Add member" })).toBeVisible();
});

test("the light theme renders the project screens", async () => {
  await noraPage.getByRole("button", { name: /Nora Vidal/ }).click();
  await noraPage.getByRole("button", { name: "Light" }).click();
  await expect(noraPage.locator("html")).toHaveAttribute("data-theme", "light");
  await noraPage.keyboard.press("Escape");
  await shot(noraPage, "project-settings-light");
  await noraPage.getByRole("link", { name: "Members" }).click();
  await shot(noraPage, "project-members-light");
  await noraPage.goto("/projects");
  await shot(noraPage, "projects-list-light");
});

test("an archived project is read-only until restored, then can be deleted", async () => {
  await noraPage.goto("/projects/acme-store/settings");
  await noraPage.getByRole("button", { name: "Archive project" }).click();
  const archive = noraPage.getByRole("dialog", { name: "Archive acme-store?" });
  await shot(noraPage, "project-archive-dialog");
  await archive.getByRole("button", { name: "Archive project" }).click();
  await expect(noraPage.getByText("This project is archived and read-only.")).toBeVisible();
  await expect(noraPage.getByRole("form", { name: "Project settings" })).toHaveCount(0);
  await noraPage.getByRole("link", { name: "Members" }).click();
  await expect(noraPage.getByRole("form", { name: "Add member" })).toHaveCount(0);
  await shot(noraPage, "project-members-archived");

  // Hidden from the default list, shown by the Status filter.
  await noraPage.goto("/projects");
  await expect(noraPage.getByRole("link", { name: "acme-store" })).toHaveCount(0);
  await noraPage.getByLabel("Status").selectOption("archived");
  await noraPage.getByRole("link", { name: "acme-store" }).click();

  await noraPage.getByRole("button", { name: "Restore", exact: true }).click();
  await noraPage
    .getByRole("dialog", { name: "Restore acme-store?" })
    .getByRole("button", { name: "Restore project" })
    .click();
  await expect(noraPage.getByText("This project is archived and read-only.")).toHaveCount(0);
  await expect(noraPage.getByRole("form", { name: "Add member" })).toBeVisible();

  await noraPage.getByRole("link", { name: "Settings" }).click();
  await noraPage.getByRole("button", { name: "Archive project" }).click();
  await noraPage
    .getByRole("dialog", { name: "Archive acme-store?" })
    .getByRole("button", { name: "Archive project" })
    .click();
  await noraPage.getByRole("button", { name: "Delete project" }).click();
  const del = noraPage.getByRole("dialog", { name: "Delete acme-store?" });
  const confirm = del.getByRole("button", { name: "Delete project" });
  await expect(confirm).toBeDisabled();
  await del.getByLabel(/to confirm/).fill("acme-store");
  await expect(del.getByText("Name matches")).toBeVisible();
  await shot(noraPage, "project-delete-dialog");
  await confirm.click();
  await expect(noraPage).toHaveURL(/\/projects$/);
  await noraPage.getByLabel("Status").selectOption("all");
  await expect(noraPage.getByText("No projects yet")).toBeVisible();
});

test("the audit log keeps the project events after deletion", async () => {
  await adminPage.goto("/users/audit");
  await adminPage.getByLabel("Action").selectOption("project_deleted");
  await expect(
    adminPage.getByRole("row").filter({ hasText: "Project deleted: acme-store" }),
  ).toHaveCount(1);
  await adminPage.getByLabel("Action").selectOption("member_added");
  await expect(
    adminPage.getByRole("row").filter({ hasText: /Member added to acme-\w+ as Viewer/ }),
  ).toHaveCount(1);
  await shot(adminPage, "audit-log-projects");
});
