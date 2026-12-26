import { gzipSync } from "node:zlib";

import { expect, test, type Page } from "@playwright/test";

import { createUser, firstSignIn, newPage, openAsAdmin, shot, watchCsp } from "./helpers.ts";

// Runs after users-projects.spec.ts (alphabetical order, one worker, one
// stack). Sara uploads code to a new project and runs a real scan with the
// three tools: the stack's worker extracts the archive and runs them in
// sandboxed containers (docker-compose.e2e.yml), Trivy with the small
// vulnerability database of internal/trivy/trivycheck.
test.describe.configure({ mode: "serial", timeout: 300_000 });
watchCsp();

let sara: Page;
let vera: Page;

/**
 * A minimal ustar archive, gzipped: regular files only. Built here so no
 * binary fixture is committed.
 */
function tarGz(files: Record<string, string>): Buffer {
  const blocks: Buffer[] = [];
  for (const [name, text] of Object.entries(files)) {
    const data = Buffer.from(text, "utf8");
    const h = Buffer.alloc(512);
    const field = (value: string, offset: number, length: number) =>
      h.write(value, offset, length, "ascii");
    const octal = (n: number, length: number) => n.toString(8).padStart(length - 1, "0") + "\0";
    field(name, 0, 100);
    field(octal(0o644, 8), 100, 8);
    field(octal(0, 8), 108, 8);
    field(octal(0, 8), 116, 8);
    field(octal(data.length, 12), 124, 12);
    field(octal(Math.floor(Date.now() / 1000), 12), 136, 12);
    field("        ", 148, 8); // checksum placeholder: spaces
    field("0", 156, 1); // regular file
    field("ustar\0", 257, 6);
    field("00", 263, 2);
    let sum = 0;
    for (const b of h) sum += b;
    field(sum.toString(8).padStart(6, "0") + "\0 ", 148, 8);
    blocks.push(h, data, Buffer.alloc((512 - (data.length % 512)) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return gzipSync(Buffer.concat(blocks));
}

// A fake token, put together here so that none is in the repository.
const TOKEN = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8";

// In calc.js a value of the request gets to eval, for the rules of Express
// (rules/express). A generic one (rules/generic) sees it too, and both are one
// finding. In files.js nothing says where the value comes from, so only a
// generic rule sees it. The other files are for Trivy.
const FILES_JS =
  "const cp = require('child_process');\n" + "function list(dir) {\n  cp.exec('ls ' + dir);\n}\n";
const CI_ENV = `# CI\nGITHUB_TOKEN=${TOKEN}\n`;
const LOCKFILE = JSON.stringify({
  name: "shop",
  version: "1.0.0",
  lockfileVersion: 3,
  packages: {
    "": { name: "shop", version: "1.0.0", dependencies: { lodash: "4.17.15" } },
    "node_modules/lodash": { version: "4.17.15" },
  },
});
// Routes of an Express application, without flaws (F-004).
const APP_JS =
  "const app = require('express')();\n" +
  "const users = require('express').Router();\n" +
  "users.get('/:id', (req, res) => res.json({ id: Number(req.params.id) }));\n" +
  "app.use('/api/users', users);\n" +
  "app.get(process.env.BASE + '/health', (req, res) => res.json({}));\n" +
  "app.use('/admin', require('@acme/admin'));\n";
const SOURCE = tarGz({
  "shop/src/app.js": APP_JS,
  "shop/src/calc.js": "function handler(req) {\n  return eval(req.body.expr);\n}\n",
  "shop/src/files.js": FILES_JS,
  "shop/ci.env": CI_ENV,
  "shop/package-lock.json": LOCKFILE,
});
// The next version, in another folder: calc.js is fixed, the command in
// files.js moved down, and report.js has a new eval.
const NEXT_SOURCE = tarGz({
  "shop-1.1/src/calc.js": "function handler(req) {\n  return Number(req.body.expr);\n}\n",
  "shop-1.1/src/files.js": "// Lists a folder.\n\n" + FILES_JS,
  "shop-1.1/src/report.js": "function report(req) {\n  return eval(req.body.total);\n}\n",
  "shop-1.1/ci.env": CI_ENV,
  "shop-1.1/package-lock.json": LOCKFILE,
});

test.beforeAll(async ({ browser }) => {
  const adminPage = await newPage(browser);
  await openAsAdmin(adminPage);
  sara = await newPage(browser);
  await firstSignIn(sara, "sara", await createUser(adminPage, "sara", "Sara Molina"));
  vera = await newPage(browser);
  await firstSignIn(vera, "vera", await createUser(adminPage, "vera", "Vera Soto"));
  await adminPage.context().close();
});

/** Opens a filter that takes several values, clicks these checkboxes and closes it. */
async function check(page: Page, name: string, ...options: string[]) {
  await page.getByRole("button", { name: new RegExp(`^${name} `) }).click();
  const list = page.getByRole("group", { name });
  for (const option of options) {
    await list.getByRole("checkbox", { name: option, exact: true }).click();
  }
  await page.keyboard.press("Escape");
}

test("a Manager opens the Scans tab of a new project and starts a scan", async () => {
  await sara.goto("/projects");
  await sara.getByRole("button", { name: "New project" }).first().click();
  const form = sara.getByRole("form", { name: "New project" });
  await form.getByLabel("Name").fill("scan-demo");
  await form.getByRole("button", { name: "Create project" }).click();
  await expect(sara).toHaveURL(/\/projects\/scan-demo\/members$/);

  await sara.getByRole("navigation", { name: "Project sections" }).getByText("Scans").click();
  await expect(sara.getByText("No scans yet")).toBeVisible();
  await expect(sara.getByText("Upload source code to run the first scan.")).toBeVisible();
  await expect(sara.getByText("No uploaded code")).toBeVisible();
  await shot(sara, "scans-empty");

  await sara.getByRole("button", { name: "New scan" }).first().click();
  await expect(sara).toHaveURL(/\/projects\/scan-demo\/scans\/new$/);
  await expect(sara.getByText("Drop a source archive here")).toBeVisible();
  await expect(sara.getByText(".zip, .tar.gz or .tgz · up to 500 MB")).toBeVisible();
  await shot(sara, "scan-new");
});

test("a file that is not an archive is refused", async () => {
  await sara.getByLabel("Source archive").setInputFiles({
    name: "notes.zip",
    mimeType: "application/zip",
    buffer: Buffer.from("these are notes, not an archive\n"),
  });
  await expect(sara.getByRole("alert")).toHaveText(
    "This file is not a zip or tar.gz archive. It was not uploaded. Choose a .zip, .tar.gz or .tgz file.",
  );
  await expect(sara.getByRole("button", { name: "Launch scan" })).toBeDisabled();
  await shot(sara, "scan-new-refused");
});

test("an archive is uploaded, extracted and scanned with the three tools", async () => {
  await sara.getByLabel("Source archive").setInputFiles({
    name: "shop-src.tar.gz",
    mimeType: "application/gzip",
    buffer: SOURCE,
  });
  // Launching is allowed while the archive is extracted; wait for Ready to
  // check the extraction result too.
  await expect(sara.getByText("Ready", { exact: true })).toBeVisible({ timeout: 120_000 });
  await expect(sara.getByText(/· 5 files · \d+ (B|KB) extracted$/)).toBeVisible();
  await expect(sara.getByText("SAST · 3 tools · shop-src.tar.gz")).toBeVisible({ timeout: 90_000 });
  await expect(sara.getByText("offline database, updated 19 Dec 2026")).toBeVisible();
  await shot(sara, "scan-new-ready");

  await sara.getByRole("button", { name: "Launch scan" }).click();
  await expect(sara).toHaveURL(/\/projects\/scan-demo\/scans\/[0-9a-f-]{36}$/);
  await expect(sara.getByRole("heading", { name: "Scan #1" })).toBeVisible();
  await expect(sara.getByRole("navigation", { name: "Breadcrumb" })).toHaveText(
    "Projects / scan-demo / Scans / #1",
  );

  const opengrep = sara.getByRole("region", { name: "Opengrep" });
  await expect(opengrep.getByText("Done")).toBeVisible({ timeout: 240_000 });
  await expect(opengrep.getByText(/^\d files scanned · 0 skipped · 0 with errors$/)).toBeVisible();
  await expect(opengrep.getByText("2 findings")).toBeVisible();
  const sca = sara.getByRole("region", { name: "Trivy (dependencies)" });
  await expect(sca.getByText("2 findings")).toBeVisible({ timeout: 120_000 });
  await expect(sca.getByText("From 1 lockfile")).toBeVisible();
  const secrets = sara.getByRole("region", { name: "Trivy (secrets)" });
  await expect(secrets.getByText("1 finding")).toBeVisible({ timeout: 120_000 });
  await expect(sara.getByRole("button", { name: "Cancel scan" })).toHaveCount(0);
  await expect(opengrep.getByText("3 routes in the code · 1 resolved")).toBeVisible();
  await shot(sara, "scan-done");
});

test("she sees the routes of the code", async () => {
  await sara.getByRole("button", { name: "View routes" }).click();
  const panel = sara.getByRole("dialog", { name: "Routes in the code" });
  await expect(panel.getByRole("row")).toHaveText([
    "MethodPathFile and lineResolved",
    "GET/api/users/:idshop/src/app.js:3Resolved",
    "GETprocess.env.BASE + '/health'shop/src/app.js:5Not resolvedThe path is not a fixed text",
    "USE/admin (router from @acme/admin)shop/src/app.js:6Not resolvedIts code is not in the upload",
  ]);
  await expect(panel.getByText("Showing 1–3 of 3 routes")).toBeVisible();
  await shot(sara, "scan-routes");
  await panel.getByLabel("Show").selectOption("Not resolved");
  await expect(panel.getByText("Showing 1–2 of 2 routes")).toBeVisible();
  await panel.getByRole("button", { name: "Close panel" }).click();
  await expect(panel).toHaveCount(0);
});

test("the project opens on the findings of the scan", async () => {
  await sara.getByRole("button", { name: "View findings" }).click();
  await expect(sara).toHaveURL(/\/projects\/scan-demo\/findings\?scan=[0-9a-f-]{36}$/);
  await expect(sara.getByRole("combobox", { name: "Scan" })).toHaveValue(/[0-9a-f-]{36}/);
  await expect(
    sara.getByText(/^Showing 1–4 of 4 vulnerabilities · scan #1 · .* · most severe first$/),
  ).toBeVisible();

  // The landing tab lists what is open in the project.
  await sara.getByRole("navigation", { name: "Breadcrumb" }).getByText("scan-demo").click();
  await expect(sara).toHaveURL(/\/projects\/scan-demo\/findings$/);
  await expect(sara.getByRole("combobox", { name: "Scan" })).toHaveValue("");
  await expect(
    sara.getByText("Showing 1–4 of 4 vulnerabilities · Open + Confirmed · most severe first"),
  ).toBeVisible();
  const table = sara.getByRole("table");
  await expect(table.getByText("New", { exact: true })).toHaveCount(0);
  await expect(table.getByRole("columnheader", { name: "CVSS 4.0" })).toBeVisible();
  const evalRow = table
    .getByRole("row")
    .filter({ has: sara.getByRole("link", { name: "Code Injection" }) });
  await expect(evalRow.getByText("Critical")).toBeVisible();
  await expect(evalRow.getByText("shop/src/calc.js:2")).toBeVisible();
  await expect(evalRow.getByText("CWE-95")).toBeVisible();
  await expect(evalRow.getByText("A05 Injection")).toBeVisible();
  await expect(evalRow.getByText("9.3")).toBeVisible();
  await expect(evalRow.getByText("Open", { exact: true })).toBeVisible();
  await expect(table.getByRole("link", { name: "OS Command Injection" })).toBeVisible();
  await shot(sara, "findings");

  await evalRow.getByRole("link", { name: "Code Injection" }).click();
  await expect(sara).toHaveURL(/\/projects\/scan-demo\/findings\/[0-9a-f-]{36}$/);
  await expect(sara.getByRole("navigation", { name: "Breadcrumb" })).toHaveText(
    "Projects / scan-demo / Findings / Code Injection",
  );
  await expect(sara.getByRole("heading", { name: "Code Injection" })).toBeVisible();
  await expect(sara.getByText("express-code-injection")).toBeVisible();
  await expect(sara.getByText("First seen in scan #1 · last seen in scan #1")).toBeVisible();
  await expect(sara.getByRole("region", { name: "Occurrences · 1" })).toBeVisible();
  const cvss = sara.getByRole("region", { name: "CVSS" });
  await expect(cvss.getByText("CVSS · shown version 4.0")).toBeVisible();
  await expect(cvss.getByText("CVSS 3.1 9.8")).toBeVisible();
  await expect(sara.getByRole("region", { name: "CWE" })).toHaveText(
    /^CWECWE-95Improper Neutralization of Directives/,
  );
  await expect(sara.getByRole("region", { name: "CAPEC" })).toHaveText(
    /CAPEC-35Leverage Executable Code in Non-Executable Files$/,
  );
  await expect(sara.getByRole("region", { name: "OWASP Top 10:2025" })).toContainText(
    "A05Injection",
  );
  const location = sara.getByRole("region", { name: "Location · code" });
  // The first one is the finding's; its data flow has it too.
  await expect(location.getByText("shop/src/calc.js", { exact: true }).first()).toBeVisible();
  await expect(location.locator("pre > div")).toHaveText([
    "1function handler(req) {",
    "2 return eval(req.body.expr);",
    "3}",
  ]);
  await expect(location.getByRole("list", { name: "Data flow" }).getByRole("listitem")).toHaveText([
    "Sourcereq.body.exprshop/src/calc.js:2",
    "Sinkreturn eval(req.body.expr);shop/src/calc.js:2",
  ]);
  await shot(sara, "finding-detail");

  await sara.getByRole("link", { name: "← Back to findings" }).click();
  await expect(sara).toHaveURL(/\/projects\/scan-demo\/findings$/);
  await expect(sara.getByRole("table")).toBeVisible();

  await sara.getByRole("link", { name: "Projects", exact: true }).first().click();
  const project = sara.getByRole("row").filter({ hasText: "scan-demo" });
  await expect(project).toContainText("SAST only");
  await expect(project.getByTitle("Critical")).toHaveText("CCritical3");
  await expect(project.getByTitle("High")).toHaveText("HHigh1");
  await shot(sara, "projects-scanned");
  await project.getByRole("link", { name: "scan-demo" }).click();
  await expect(sara).toHaveURL(/\/projects\/scan-demo\/findings$/);
});

test("dependency and secret findings show their own location", async () => {
  const open = async (name: string) => {
    await sara.goto("/projects/scan-demo/findings");
    const row = sara.getByRole("row").filter({ has: sara.getByRole("link", { name }) });
    await expect(row).toBeVisible();
    return row;
  };
  let row = await open("Prototype pollution in lodash");
  await expect(row.getByText("SCA · Trivy")).toBeVisible();
  await expect(row.getByText("lodash@4.17.15")).toBeVisible();
  await expect(row.getByText("est.")).toBeVisible();
  await expect(row.getByText("A03 Software Supply Chain Failures")).toBeVisible();
  await row.getByRole("link").click();
  const dependency = sara.getByRole("region", { name: "Location · dependency" });
  await expect(dependency.getByText("CVEs · 2")).toBeVisible();
  await expect(dependency.getByRole("listitem")).toHaveText([
    /^CVE-2020-8203.*→4\.17\.19$/,
    /^CVE-2020-28500.*→4\.17\.21$/,
  ]);
  await expect(sara.getByRole("region", { name: "CWE" })).toHaveText(
    /^CWECWE-1321Improperly .*CWE-1333Inefficient Regular Expression Complexity$/,
  );
  // Those of the CVE with the highest score first; the fourth is the other's.
  const capec = sara.getByRole("region", { name: "CAPEC" });
  await expect(capec.getByRole("listitem")).toHaveText([/^CAPEC-1A/, /^CAPEC-77/, /^CAPEC-180/]);
  await expect(capec.getByRole("button")).toHaveCSS("font-size", "13px");
  await capec.getByRole("button", { name: "Show all 4" }).click();
  await expect(capec.getByRole("listitem").last()).toHaveText(/^CAPEC-492/);
  await shot(sara, "finding-capec");
  // In a narrow window nothing runs out of its card.
  const size = sara.viewportSize();
  for (const width of [1210, 1000, 910, 600]) {
    await sara.setViewportSize({ width, height: 800 });
    for (const name of ["CVSS", "CWE", "OWASP Top 10:2025", "CAPEC"]) {
      const over = await sara
        .getByRole("region", { name, exact: true })
        .evaluate((x) => x.scrollWidth - x.clientWidth);
      expect(over, `${name} at ${width}`).toBe(0);
    }
    if (width === 1000) await shot(sara, "finding-capec-narrow");
  }
  if (size) await sara.setViewportSize(size);
  await expect(dependency.getByText("shop/package-lock.json")).toBeVisible();
  await expect(sara.getByText("4.0 estimated from 3.1")).toBeVisible();
  await shot(sara, "finding-dependency");

  row = await open("Hard-coded secret: GitHub Personal Access Token");
  await expect(row.getByText("Secrets · Trivy")).toBeVisible();
  await expect(row.getByText("shop/ci.env:2")).toBeVisible();
  const answer = sara.waitForResponse(/\/vulnerabilities\/[0-9a-f-]{36}$/);
  await row.getByRole("link").click();
  const secret = sara.getByRole("region", { name: "Location · secret" });
  await expect(secret.getByText("Stored redacted. The full value is never kept.")).toBeVisible();
  // Neither the page nor the API holds any part of the value.
  expect(await (await answer).text()).not.toContain(TOKEN.slice(4, 12));
  expect(await sara.content()).not.toContain(TOKEN.slice(4, 12));
  await shot(sara, "finding-secret");

  await sara.getByRole("button", { name: /Sara Molina/ }).click();
  await sara.getByRole("button", { name: "Light" }).click();
  await expect(sara.locator("html")).toHaveAttribute("data-theme", "light");
  await sara.keyboard.press("Escape");
  await shot(sara, "finding-secret-light");
  await open("Prototype pollution in lodash");
  await shot(sara, "findings-light");
  await sara.getByRole("link", { name: "Prototype pollution in lodash" }).click();
  await expect(dependency).toBeVisible();
  await shot(sara, "finding-dependency-light");
  await sara.getByRole("link", { name: "← Back to findings" }).click();
  await expect(sara.getByRole("table")).toBeVisible();
});

test("a Manager triages a finding, and a Viewer only reads it", async () => {
  await sara.getByRole("link", { name: "OS Command Injection" }).click();
  const form = sara.getByRole("form", { name: "Triage" });
  const history = sara.getByRole("region", { name: "History" }).getByRole("listitem");
  await expect(form.getByRole("radio", { name: "Open" })).toBeChecked();
  await expect(history).toHaveText([/whisker found in scan #1/]);
  await form.getByRole("radio", { name: "Accepted risk" }).check();
  await form.getByRole("textbox").fill("Only <b>admins</b> reach it.");
  await form.getByRole("button", { name: "Save" }).click();
  await expect(history).toHaveText([
    /Sara Molina changed status Open → Accepted risk.*“Only <b>admins<\/b> reach it\.”/,
    /whisker found in scan #1/,
  ]);
  await expect(form.getByRole("textbox")).toHaveValue("");

  // It is no longer among what is to be solved, until it is confirmed.
  await sara.getByRole("link", { name: "← Back to findings" }).click();
  await expect(
    sara.getByText(/^Showing 1–3 of 3 vulnerabilities · Open \+ Confirmed/),
  ).toBeVisible();
  await check(sara, "Status", "All", "Accepted risk");
  await sara.getByRole("link", { name: "OS Command Injection" }).click();
  await form.getByRole("radio", { name: "Confirmed" }).check();
  await form.getByRole("textbox").fill("Reproduced. Fix planned for release 2.3.");
  await shot(sara, "finding-triage-light");
  await form.getByRole("button", { name: "Save" }).click();
  await expect(history).toHaveCount(3);
  await shot(sara, "finding-triaged-light");
  const url = sara.url();

  await sara.goto("/projects/scan-demo/members");
  await sara.getByRole("combobox", { name: "User" }).fill("vera");
  await sara.getByRole("listbox").getByText("Vera Soto").click();
  await sara.getByLabel("Role", { exact: true }).selectOption("viewer");
  await sara.getByRole("button", { name: "Add", exact: true }).click();
  await expect(sara.getByRole("row").filter({ hasText: "Vera Soto" })).toContainText("Viewer");

  await vera.goto(url);
  const panel = vera.getByRole("region", { name: "Triage" });
  await expect(panel.getByText("Confirmed")).toBeVisible();
  await expect(panel.getByText("“Reproduced. Fix planned for release 2.3.”")).toBeVisible();
  await expect(panel.getByText(/^Sara Molina · Today, /)).toBeVisible();
  await expect(vera.getByRole("radio")).toHaveCount(0);
  await expect(vera.getByRole("button", { name: "Save" })).toHaveCount(0);
  await shot(vera, "finding-triage-viewer");
  await sara.goto("/projects/scan-demo/findings");
});

test("a Manager edits the report texts, and restores one", async () => {
  await sara.getByRole("link", { name: "OS Command Injection" }).click();
  const section = sara.getByRole("region", { name: "Report texts" });
  await section.getByRole("button", { name: "Edit texts" }).click();
  await section.getByRole("textbox", { name: "Title" }).fill("Anyone can run commands");
  await section
    .getByRole("textbox", { name: "Impact" })
    .fill("Full <b>control</b>.\n\nOf the server.");
  await shot(sara, "finding-texts-edit-light");
  await section.getByRole("button", { name: "Save" }).click();
  await expect(
    sara.getByRole("heading", { name: "Anyone can run commands", level: 2 }),
  ).toBeVisible();
  await expect(section.getByText("Full <b>control</b>.\n\nOf the server.")).toBeVisible();
  await expect(section.getByText("Edited by Sara Molina")).toHaveCount(2);
  const history = sara.getByRole("region", { name: "History" });
  await expect(history.getByText("Sara Molina edited Title")).toBeVisible();
  await sara.getByRole("button", { name: /Sara Molina/ }).click();
  await sara.getByRole("button", { name: "Dark" }).click();
  await sara.keyboard.press("Escape");
  await shot(sara, "finding-texts");

  // The list and the search know both titles.
  await sara.goto("/projects/scan-demo/findings");
  for (const text of ["anyone can run", "os command run"]) {
    await sara.getByRole("searchbox").fill(text);
    await expect(sara.getByText(/^Showing 1–1 of 1 vulnerabilities/)).toBeVisible();
    await expect(sara.getByRole("link", { name: "Anyone can run commands" })).toBeVisible();
  }
  await sara.getByRole("link", { name: "Anyone can run commands" }).click();

  await section.getByRole("button", { name: "Restore original: Title" }).click();
  const dialog = sara.getByRole("dialog", { name: "Restore the original title?" });
  await expect(dialog.getByText(/is replaced by the text from Opengrep/)).toBeVisible();
  await shot(sara, "finding-texts-restore");
  await dialog.getByRole("button", { name: "Restore original" }).click();
  await expect(sara.getByRole("heading", { name: "OS Command Injection", level: 2 })).toBeVisible();
  await expect(history.getByText("Sara Molina restored the original Title")).toBeVisible();
  await expect(section.getByText("Edited by Sara Molina")).toHaveCount(1);
  await sara.getByRole("button", { name: /Sara Molina/ }).click();
  await sara.getByRole("button", { name: "Light" }).click();
  await sara.keyboard.press("Escape");
  await sara.goto("/projects/scan-demo/findings");
});

test("a Manager adjusts a CVSS vector, and the lists use it", async () => {
  const theme = async (name: string) => {
    await sara.getByRole("button", { name: /Sara Molina/ }).click();
    await sara.getByRole("button", { name }).click();
    await sara.keyboard.press("Escape");
  };
  await sara.getByRole("link", { name: "OS Command Injection" }).click();
  await sara.getByRole("button", { name: "Adjust vector…" }).click();
  const dialog = sara.getByRole("dialog", { name: "Adjust CVSS 4.0 vector" });
  const choose = (metric: string, value: string) =>
    dialog.getByRole("group", { name: metric }).getByRole("radio", { name: value }).check();
  await expect(dialog.getByText("9.3", { exact: true })).toBeVisible();
  for (const metric of ["Confidentiality", "Integrity", "Availability"]) {
    await choose(`${metric} (vulnerable system)`, "Low");
  }
  await choose("Privileges required", "High");
  await expect(
    dialog.getByText("CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N"),
  ).toBeVisible();
  await expect(dialog.getByText("5.1", { exact: true })).toBeVisible();
  await dialog.getByRole("button", { name: "Save adjustment" }).click();
  await expect(dialog.getByText("Add a justification to save the adjustment.")).toBeVisible();
  await shot(sara, "finding-cvss-missing-light");
  await dialog.getByRole("textbox").fill("Only <b>admins</b> reach it.");
  await shot(sara, "finding-cvss-editor-light");
  // In a narrow window nothing runs out of the dialog.
  const size = sara.viewportSize();
  for (const width of [700, 500, 380]) {
    await sara.setViewportSize({ width, height: 800 });
    expect(await dialog.evaluate((x) => x.scrollWidth - x.clientWidth), `at ${width}`).toBe(0);
  }
  await shot(sara, "finding-cvss-editor-narrow");
  if (size) await sara.setViewportSize(size);
  await dialog.getByRole("button", { name: "Save adjustment" }).click();
  await expect(dialog).toHaveCount(0);
  const cvss = sara.getByRole("region", { name: "CVSS" });
  await expect(cvss.getByText("Adjusted · original 9.3")).toBeVisible();
  await expect(cvss.getByText(/^Adjusted by Sara Molina · Today, /)).toBeVisible();
  await expect(sara.getByRole("region", { name: "History" })).toContainText(
    "Sara Molina adjusted CVSS 4.0 9.3 → 5.1",
  );
  await shot(sara, "finding-adjusted-light");
  await theme("Dark");
  await shot(sara, "finding-adjusted");
  await sara.getByRole("button", { name: "Adjust vector…" }).click();
  await expect(dialog.getByText("5.1", { exact: true })).toBeVisible();
  await shot(sara, "finding-cvss-editor");
  await dialog.getByRole("button", { name: "Cancel" }).click();

  // It is the last of the list now, and one critical less.
  await sara.goto("/projects/scan-demo/findings");
  const last = sara.getByRole("row").last();
  await expect(last).toContainText("OS Command Injection");
  await expect(last.getByText("Medium")).toBeVisible();
  await expect(last.getByText("5.1")).toBeVisible();
  await expect(last.getByText("adj.")).toBeVisible();
  await expect(sara.getByRole("table").getByText("adj.")).toHaveCount(1);
  await shot(sara, "findings-adjusted");
  await theme("Light");
  await sara.goto("/projects");
  const project = sara.getByRole("row").filter({ hasText: "scan-demo" });
  await expect(project.getByTitle("Critical")).toHaveText("CCritical2");
  await expect(project.getByTitle("Medium")).toHaveText("MMedium1");

  await sara.goto("/projects/scan-demo/findings");
  await sara.getByRole("link", { name: "OS Command Injection" }).click();
  await vera.goto(sara.url());
  await expect(vera.getByText("Adjusted · original 9.3")).toBeVisible();
  await expect(vera.getByRole("button", { name: /Adjust vector|Restore original/ })).toHaveCount(0);
  await sara.goto("/projects/scan-demo/findings");
});

test("a second scan marks what is new and what was fixed", async () => {
  await sara.getByRole("button", { name: "New scan" }).click();
  await sara.getByLabel("Source archive").setInputFiles({
    name: "shop-src-1.1.tar.gz",
    mimeType: "application/gzip",
    buffer: NEXT_SOURCE,
  });
  await expect(sara.getByText("Ready", { exact: true })).toBeVisible({ timeout: 120_000 });
  await sara.getByRole("button", { name: "Launch scan" }).click();
  await expect(sara.getByRole("heading", { name: "Scan #2" })).toBeVisible();
  await expect(sara.getByRole("button", { name: "Cancel scan" })).toHaveCount(0, {
    timeout: 240_000,
  });

  await sara.getByRole("navigation", { name: "Breadcrumb" }).getByText("scan-demo").click();
  await expect(
    sara.getByText("Showing 1–4 of 4 vulnerabilities · Open + Confirmed · most severe first"),
  ).toBeVisible();
  const row = (text: string) => sara.getByRole("row").filter({ hasText: text });
  await expect(row("src/report.js:2").getByText("New", { exact: true })).toBeVisible();
  await expect(sara.getByRole("table").getByText("New", { exact: true })).toHaveCount(1);
  await expect(row("src/calc.js")).toHaveCount(0);
  await shot(sara, "findings-second-scan-light");

  // The command moved within its file: it is still the same one.
  await row("src/files.js:5").getByRole("link").click();
  await expect(sara.getByText("First seen in scan #1 · last seen in scan #2")).toBeVisible();
  // What was decided stays.
  await expect(sara.getByRole("radio", { name: "Confirmed" })).toBeChecked();
  await expect(sara.getByText("Full <b>control</b>.\n\nOf the server.")).toBeVisible();
  await expect(sara.getByText("Adjusted · original 9.3")).toBeVisible();
  await sara.getByRole("button", { name: "Restore original score" }).click();
  const restore = sara.getByRole("dialog", { name: "Restore the original score?" });
  await expect(restore.getByText(/the original score, 9\.3 Critical/)).toBeVisible();
  await shot(sara, "finding-cvss-restore-light");
  await restore.getByRole("button", { name: "Restore original" }).click();
  await expect(sara.getByText("Adjusted · original 9.3")).toHaveCount(0);
  await expect(
    sara.getByText("Sara Molina restored the original CVSS 4.0 5.1 → 9.3"),
  ).toBeVisible();
  const cells = sara.getByRole("region", { name: "Occurrences · 2" }).getByRole("cell");
  await expect(cells).toHaveText([
    ...["Opengrep", "#2", "shop-1.1/src/files.js:5", ""],
    ...["Opengrep", "#1", "shop/src/files.js:3", ""],
  ]);
  await shot(sara, "finding-occurrences-light");

  // The first scan's list keeps the one that is now fixed.
  await sara.getByRole("link", { name: "← Back to findings" }).click();
  const select = sara.getByRole("combobox", { name: "Scan" });
  await select.selectOption({ index: 2 });
  await expect(sara.getByText(/^Showing 1–4 of 4 vulnerabilities · scan #1 · /)).toBeVisible();
  await expect(row("src/calc.js:2").getByText("Fixed")).toBeVisible();
  await expect(row("src/report.js")).toHaveCount(0);
  await sara.getByRole("button", { name: /Sara Molina/ }).click();
  await sara.getByRole("button", { name: "Dark" }).click();
  await sara.keyboard.press("Escape");
  await shot(sara, "findings-first-scan");
  await row("src/calc.js:2").getByRole("link").click();
  // The list's Status filter says "Fixed" too: wait for the finding's page.
  await expect(sara.getByRole("region", { name: "Occurrences · 1" })).toBeVisible();
  await expect(sara.getByRole("radio", { name: "Fixed" })).toBeChecked();
  await expect(
    sara.getByText("whisker changed status Open → Fixed in scan #2", { exact: true }),
  ).toBeVisible();
  await shot(sara, "finding-fixed");
  await sara.getByRole("link", { name: "← Back to findings" }).click();
  await expect(sara).toHaveURL(/\/findings\?scan=[0-9a-f-]{36}$/);
});

test("findings are searched and filtered, and the URL keeps it", async () => {
  await sara.goto("/projects/scan-demo/findings");
  const link = (name: string) => sara.getByRole("link", { name });
  const summary = sara.getByLabel("Vulnerabilities by severity");
  await expect(summary).toHaveText("Critical3High1Medium0Low0None0");

  // A CVE that is not the one the row shows.
  await sara.getByRole("searchbox").fill("cve-2020-28500");
  await expect(
    sara.getByText(/^Showing 1–1 of 1 vulnerabilities · Open \+ Confirmed · /),
  ).toBeVisible();
  await expect(link("Prototype pollution in lodash")).toBeVisible();
  await expect(sara).toHaveURL(/\/findings\?q=cve-2020-28500$/);
  await sara.reload();
  await expect(sara.getByRole("searchbox")).toHaveValue("cve-2020-28500");
  await expect(
    sara.getByText(/^Showing 1–1 of 1 vulnerabilities · Open \+ Confirmed · /),
  ).toBeVisible();

  await check(sara, "Severity", "Critical");
  await expect(sara.getByText("No vulnerabilities match these filters")).toBeVisible();
  // The summary still says where the match is.
  await expect(summary).toHaveText("Critical0High1Medium0Low0None0");
  await shot(sara, "findings-no-match");
  await sara.getByRole("button", { name: "Clear filters" }).click();
  await expect(
    sara.getByText(/^Showing 1–4 of 4 vulnerabilities · Open \+ Confirmed · /),
  ).toBeVisible();

  // Everything but the dependencies, without closing the list.
  await sara.getByRole("button", { name: "Category All" }).click();
  const categories = sara.getByRole("group", { name: "Category" });
  await categories.getByRole("checkbox", { name: "SAST" }).check();
  await categories.getByRole("checkbox", { name: "Secrets" }).check();
  await expect(sara.getByText(/^Showing 1–3 of 3 vulnerabilities · /)).toBeVisible();
  await expect(sara.getByRole("button", { name: "Category SAST, Secrets" })).toBeVisible();
  await expect(sara).toHaveURL(/\?category=sast&category=secrets$/);
  await shot(sara, "findings-categories");
  await sara.getByRole("button", { name: /Sara Molina/ }).click();
  await sara.getByRole("button", { name: "Light" }).click();
  await sara.keyboard.press("Escape");
  await sara.getByRole("button", { name: "Category SAST, Secrets" }).click();
  await shot(sara, "findings-categories-light");
  await sara.keyboard.press("Escape");
  await sara.getByRole("button", { name: "OWASP All" }).click();
  await shot(sara, "findings-owasp-light");
  await sara.keyboard.press("Escape");
  // In a narrow window every list stays inside it.
  const size = sara.viewportSize();
  for (const width of [1100, 900, 700, 480]) {
    await sara.setViewportSize({ width, height: 800 });
    for (const name of ["Severity", "Status", "Category", "Tool", "CWE", "OWASP"]) {
      await sara.getByRole("button", { name: new RegExp(`^${name} `) }).click();
      const box = await sara.getByRole("group", { name }).boundingBox();
      expect(box?.x, `${name} at ${width}`).toBeGreaterThanOrEqual(0);
      expect((box?.x ?? 0) + (box?.width ?? 0), `${name} at ${width}`).toBeLessThanOrEqual(width);
      await sara.keyboard.press("Escape");
    }
  }
  if (size) await sara.setViewportSize(size);
  await sara.keyboard.press("Escape");
  await check(sara, "Status", "False positive", "Fixed");
  await expect(sara.getByRole("button", { name: "Status 4 selected" })).toBeVisible();
  await shot(sara, "findings-selected-light");
  await sara.getByRole("button", { name: /Sara Molina/ }).click();
  await sara.getByRole("button", { name: "Dark" }).click();
  await sara.keyboard.press("Escape");
  await sara.getByRole("button", { name: /^Status / }).click();
  await shot(sara, "findings-status");
  await sara.keyboard.press("Escape");
  await check(sara, "Category", "All");

  await check(sara, "Status", "All");
  await check(sara, "CWE", "CWE-95");
  await expect(
    sara.getByText("Showing 1–2 of 2 vulnerabilities · All statuses · most severe first"),
  ).toBeVisible();
  await shot(sara, "findings-filtered");
  await sara.getByRole("checkbox", { name: "New in latest scan" }).check();
  await expect(sara.getByText(/^Showing 1–1 of 1 vulnerabilities · /)).toBeVisible();
  await link("Code Injection").click();
  await expect(sara.getByRole("region", { name: "Occurrences · 1" })).toBeVisible();
  await link("← Back to findings").click();
  await expect(sara).toHaveURL(/\?status=all&cwe=95&new=true$/);
  await expect(sara.getByRole("checkbox", { name: "New in latest scan" })).toBeChecked();
});

test("the Findings page lists the vulnerabilities of every project of the user", async () => {
  await sara.getByRole("navigation", { name: "Main" }).getByText("Projects").click();
  await sara.getByRole("button", { name: "New project" }).first().click();
  const form = sara.getByRole("form", { name: "New project" });
  await form.getByLabel("Name").fill("scan-other");
  await form.getByRole("combobox", { name: "CVSS version shown" }).selectOption("CVSS 3.1");
  await form.getByRole("button", { name: "Create project" }).click();
  await expect(sara).toHaveURL(/\/projects\/scan-other\/members$/);
  await sara.goto("/projects/scan-other/scans/new");
  await sara.getByLabel("Source archive").setInputFiles({
    name: "other-src.tar.gz",
    mimeType: "application/gzip",
    buffer: SOURCE,
  });
  await expect(sara.getByText("Ready", { exact: true })).toBeVisible({ timeout: 120_000 });
  await sara.getByRole("button", { name: "Launch scan" }).click();
  await expect(sara.getByRole("heading", { name: "Scan #1" })).toBeVisible();
  await expect(sara.getByRole("button", { name: "Cancel scan" })).toHaveCount(0, {
    timeout: 240_000,
  });

  await sara.getByRole("navigation", { name: "Main" }).getByText("Findings").click();
  await expect(sara).toHaveURL(/\/findings$/);
  await expect(
    sara.getByText(
      "Showing 1–8 of 8 vulnerabilities in 2 projects · Open + Confirmed · most severe first",
    ),
  ).toBeVisible();
  // The projects show different CVSS versions.
  await expect(sara.getByText("CVSS 3.1")).toHaveCount(4);
  await expect(sara.getByText("CVSS 4.0")).toHaveCount(4);
  await expect(sara.getByRole("combobox", { name: "Scan" })).toBeDisabled();
  // Every column fits.
  const table = sara.getByRole("table").locator("..");
  expect(await table.evaluate((x) => x.scrollWidth - x.clientWidth)).toBe(0);
  await shot(sara, "all-findings");
  await sara.getByRole("button", { name: /Sara Molina/ }).click();
  await sara.getByRole("button", { name: "Light" }).click();
  await sara.keyboard.press("Escape");
  await shot(sara, "all-findings-light");
  await sara.getByRole("button", { name: /Sara Molina/ }).click();
  await sara.getByRole("button", { name: "Dark" }).click();
  await sara.keyboard.press("Escape");

  await sara.getByRole("combobox", { name: "Project" }).selectOption("scan-other");
  await sara.getByRole("combobox", { name: "Scan" }).selectOption("#1");
  await check(sara, "Category", "SCA");
  await expect(
    sara.getByText(/^Showing 1–1 of 1 vulnerabilities in 1 project · scan #1 · /),
  ).toBeVisible();
  await expect(sara.getByRole("columnheader", { name: "CVSS 3.1" })).toBeVisible();
  await sara.reload();
  await sara.getByRole("link", { name: "Prototype pollution in lodash" }).click();
  await expect(sara).toHaveURL(/\/projects\/scan-other\/findings\/[0-9a-f-]{36}$/);
  await sara.getByRole("link", { name: "← Back to findings" }).click();
  await expect(sara).toHaveURL(/\/findings\?project=scan-other&category=sca&scan=[0-9a-f-]{36}$/);
  await expect(sara.getByText(/^Showing 1–1 of 1 vulnerabilities in 1 project · /)).toBeVisible();
});

test("the Scans page lists the scans of every project the user can see", async () => {
  await sara.getByRole("navigation", { name: "Main" }).getByText("Scans").click();
  await expect(sara).toHaveURL(/\/scans$/);
  await expect(sara.getByText("Showing 1–3 of 3 scans in 2 projects · newest first")).toBeVisible();
  const table = sara.getByRole("table").locator("..");
  expect(await table.evaluate((x) => x.scrollWidth - x.clientWidth)).toBe(0);
  await shot(sara, "all-scans");
  await sara.getByRole("button", { name: /Sara Molina/ }).click();
  await sara.getByRole("button", { name: "Light" }).click();
  await sara.keyboard.press("Escape");
  await shot(sara, "all-scans-light");
  await sara.getByRole("button", { name: /Sara Molina/ }).click();
  await sara.getByRole("button", { name: "Dark" }).click();
  await sara.keyboard.press("Escape");

  await sara.getByRole("combobox", { name: "Project" }).selectOption("scan-demo");
  await check(sara, "Status", "Done", "Failed");
  await sara.getByRole("combobox", { name: "Launched by" }).selectOption("sara");
  await expect(sara.getByText("Showing 1–2 of 2 scans in 1 project · newest first")).toBeVisible();
  await expect(sara).toHaveURL(
    /\/scans\?project=scan-demo&status=done&status=failed&launched_by=[0-9a-f-]{36}$/,
  );
  await sara.reload();
  await expect(sara.getByText("Showing 1–2 of 2 scans in 1 project · newest first")).toBeVisible();
  await expect(
    sara.getByRole("combobox", { name: "Launched by" }).locator("option:checked"),
  ).toHaveText("sara");
  await check(sara, "Status", "All", "Cancelled");
  await expect(sara.getByText("No scans match these filters")).toBeVisible();
  await shot(sara, "all-scans-no-match");
  await sara.getByRole("button", { name: "Clear filters" }).click();
  await expect(sara.getByRole("link", { name: "scan-other" })).toBeVisible();

  // Vera is a member of one of the projects.
  await vera.goto("/scans");
  await expect(vera.getByText("Showing 1–2 of 2 scans in 1 project · newest first")).toBeVisible();
  await expect(vera.getByText("scan-other")).toHaveCount(0);
});

test("the Dashboard counts what its links list, and Overview does for a project", async () => {
  const total = (page: Page) => page.getByText(/^Showing .* vulnerabilities/);
  /** Follows every count there and checks that its list has as many. */
  const followAll = async (page: Page, url: string) => {
    await page.goto(url);
    const panels = page.getByRole("region", {
      name: /^(Open vulnerabilities by OWASP|By triage status|Open by tool)/,
    });
    const cards = page.getByLabel("Open vulnerabilities by severity");
    await expect(panels).toHaveCount(3);
    const counts = [];
    for (const link of [
      ...(await cards.getByRole("link").all()),
      ...(await panels.getByRole("link").all()),
    ]) {
      const text = (await link.textContent()) ?? "";
      counts.push({ text, to: (await link.getAttribute("href")) ?? "" });
    }
    expect(counts.length).toBeGreaterThan(12);
    for (const { text, to } of counts) {
      const n = Number(/\d+$/.exec(text)?.[0]);
      await page.goto(to);
      if (n === 0) await expect(page.getByText(/^No vulnerabilities match/), to).toBeVisible();
      else await expect(total(page), to).toContainText(` of ${n} vulnerabilities`);
    }
  };

  await sara.getByRole("navigation", { name: "Main" }).getByText("Dashboard").click();
  await expect(sara.getByText("Open vulnerabilities by severity · 2 projects")).toBeVisible();
  const recent = sara.getByRole("region", { name: "Recent scans" });
  await expect(recent.getByRole("row")).toHaveCount(4);
  const projects = sara.getByRole("region", { name: "Projects" });
  await expect(projects.getByRole("rowheader")).toHaveText([/^scan-other/, /^scan-demo/]);
  // Every column fits, and nothing runs out of the page in other widths.
  const table = recent.getByRole("table").locator("..");
  expect(await table.evaluate((x) => x.scrollWidth - x.clientWidth)).toBe(0);
  const label = sara.getByText("Trivy (dependencies)");
  expect(await label.evaluate((x) => x.scrollWidth - x.clientWidth)).toBe(0);
  const theme = async (name: "Light" | "Dark") => {
    await sara.getByRole("button", { name: /Sara Molina/ }).click();
    await sara.getByRole("button", { name }).click();
    await sara.keyboard.press("Escape");
  };
  const size = sara.viewportSize();
  for (const width of [1440, 1280, 1000, 700]) {
    await sara.setViewportSize({ width, height: 900 });
    const over = () =>
      sara.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    expect(await over(), `at ${width}`).toBeLessThanOrEqual(0);
    await shot(sara, `dashboard-${width}`);
  }
  await sara.setViewportSize({ width: 1440, height: 900 });
  await theme("Light");
  await shot(sara, "dashboard-1440-light");
  await sara.goto("/projects/scan-demo/overview");
  await expect(sara.getByRole("region", { name: "Recent scans" })).toBeVisible();
  await shot(sara, "overview-1440-light");
  await theme("Dark");
  await shot(sara, "overview-1440");
  // The Scans page, at the design's width.
  await sara.goto("/scans");
  await expect(sara.getByRole("table")).toBeVisible();
  await shot(sara, "all-scans-1440");
  if (size) await sara.setViewportSize(size);

  await followAll(sara, "/dashboard");
  await followAll(sara, "/projects/scan-demo/overview");

  // Vera only sees her project.
  await vera.goto("/dashboard");
  await expect(vera.getByText("Open vulnerabilities by severity · 1 project")).toBeVisible();
  await expect(vera.getByRole("region", { name: "Projects" }).getByRole("rowheader")).toHaveCount(
    1,
  );
  await expect(vera.getByText("scan-other")).toHaveCount(0);
});

test("the Scans tab lists the scans, and a Manager deletes the uploaded code", async () => {
  await sara.goto("/projects/scan-demo");
  await sara.getByRole("navigation", { name: "Project sections" }).getByText("Scans").click();
  const row = sara.getByRole("row").filter({ has: sara.getByRole("link", { name: "#1" }) });
  await expect(row.getByText("Done")).toBeVisible();
  await expect(row.getByText("shop-src.tar.gz")).toBeVisible();
  // A scan counts findings as its tools reported them: two for lodash.
  await expect(row.getByRole("cell").last()).toHaveText("5");
  await expect(sara.getByText("Showing 1–2 of 2 scans · newest first")).toBeVisible();
  await expect(sara.getByText(/^Uploaded code: 2 archives · /)).toBeVisible();
  await shot(sara, "scans-list");

  await sara.getByRole("button", { name: "Delete uploaded code…" }).click();
  const dialog = sara.getByRole("dialog", { name: "Delete uploaded code?" });
  await dialog.getByRole("button", { name: "Delete code" }).click();
  await expect(sara.getByText("Deleted the code of 2 uploads.")).toBeVisible();
  await expect(sara.getByText("No uploaded code")).toBeVisible();

  await row.getByRole("link", { name: "#1" }).click();
  await expect(sara.getByText(/^The code of this scan was deleted on /)).toBeVisible();
  await shot(sara, "scan-code-deleted");
});
