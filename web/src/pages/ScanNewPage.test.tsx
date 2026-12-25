import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { setSession } from "../api/client.ts";
import type { Project } from "../features/projects/format.ts";
import type { CodeUpload } from "../features/scans/format.ts";
import { adminUser, fakeApi } from "../test/fakeApi.ts";
import { project, PROJECT_ID, regularUser } from "../test/projects.ts";
import { renderApp } from "../test/render.tsx";
import {
  FakeXHR,
  projectCode,
  scan,
  SCAN_ID,
  TOOL_LIST,
  upload,
  UPLOAD_ID,
} from "../test/scans.ts";

beforeEach(() => {
  FakeXHR.install();
  setSession(regularUser.csrf_token);
});

afterEach(() => {
  setSession(null);
  vi.unstubAllGlobals();
});

const base = `/api/v1/projects/${PROJECT_ID}`;

function setup(
  p: Project,
  { stored = upload(), me = regularUser, extra = {} } = {} as {
    stored?: CodeUpload;
    me?: typeof adminUser;
    extra?: Parameters<typeof fakeApi>[0];
  },
) {
  const api = fakeApi({
    "GET /api/v1/auth/me": () => ({ status: 200, body: me }),
    "GET /api/v1/projects": (req) => {
      const name = new URL(req.url).searchParams.get("name");
      return { status: 200, body: { projects: name === p.name ? [p] : [] } };
    },
    "GET /api/v1/scan-tools": () => ({ status: 200, body: { tools: TOOL_LIST } }),
    [`GET ${base}/code`]: () => ({ status: 200, body: projectCode() }),
    [`GET ${base}/uploads/${UPLOAD_ID}`]: () => ({ status: 200, body: stored }),
    [`GET ${base}/scans/${SCAN_ID}`]: () => ({ status: 200, body: scan({ status: "queued" }) }),
    ...extra,
  });
  const app = renderApp(`/projects/${p.name}/scans/new`);
  return { api, ...app, user: userEvent.setup() };
}

function archive(name = "acme-webshop-src.zip", size = 300 << 20): File {
  const f = new File(["PK"], name, { type: "application/zip" });
  Object.defineProperty(f, "size", { value: size });
  return f;
}

async function choose(file: File) {
  const input = await screen.findByLabelText("Source archive");
  fireEvent.change(input, { target: { files: [file] } });
}

const launchButton = () => screen.getByRole("button", { name: "Launch scan" }) as HTMLButtonElement;

describe("ScanNewPage", () => {
  it("shows the 0.1 frame: drop zone with the server's limit, tools and launch bar", async () => {
    setup(project({ my_role: "analyst" }));
    expect(await screen.findByText("Drop a source archive here")).toBeTruthy();
    expect(await screen.findByText(".zip, .tar.gz or .tgz · up to 500 MB")).toBeTruthy();
    expect(screen.getByRole("navigation", { name: "Breadcrumb" }).textContent).toBe(
      "Projects / acme-webshop / New scan",
    );
    // No tabs and no header buttons on New scan (design: 0.1 frame).
    expect(screen.queryByRole("navigation", { name: "Project sections" })).toBeNull();
    expect(screen.queryByRole("button", { name: "New scan" })).toBeNull();
    for (const name of [
      /^Opengrep · code analysis\s*generic rules for JavaScript\/TypeScript, Python, Java, PHP and Go$/,
      /^Trivy · dependencies\s*offline database, updated 19 Dec 2026$/,
      /^Trivy · secrets\s*stored redacted, the full value is never kept$/,
    ]) {
      const tool = await screen.findByRole("checkbox", { name });
      expect((tool as HTMLInputElement).checked).toBe(true);
    }
    expect(screen.getByText("SAST · 3 tools")).toBeTruthy();
    expect(launchButton().disabled).toBe(true);
    expect(screen.getByText("Archives are extracted safely and never executed.")).toBeTruthy();
  });

  it("uploads with progress and the CSRF token, then launches once ready", async () => {
    const { user, api, router } = setup(project(), {
      extra: {
        [`POST ${base}/scans`]: () => ({ status: 201, body: scan({ status: "queued" }) }),
      },
    });
    await screen.findByText(".zip, .tar.gz or .tgz · up to 500 MB");
    await choose(archive());
    const xhr = FakeXHR.last();
    expect(xhr.method).toBe("POST");
    expect(xhr.url).toBe(`${base}/uploads?filename=acme-webshop-src.zip`);
    expect(xhr.headers["Content-Type"]).toBe("application/octet-stream");
    expect(xhr.headers["X-CSRF-Token"]).toBe(regularUser.csrf_token);

    xhr.progress(186 << 20, 300 << 20);
    expect(await screen.findByText("Uploading · 186 MB of 300 MB · 62%")).toBeTruthy();
    expect(
      screen.getByRole("progressbar", { name: "Upload progress" }).getAttribute("aria-valuenow"),
    ).toBe("62");

    xhr.respond(201, upload({ status: "uploaded", extracted: undefined }));
    expect(await screen.findByText("300 MB · 4,218 files · 312 MB extracted")).toBeTruthy();
    expect(screen.getByText("Ready")).toBeTruthy();
    expect(screen.getByText("SAST · 3 tools · acme-webshop-src.zip")).toBeTruthy();

    await user.click(launchButton());
    await waitFor(() =>
      expect(router.state.location.pathname).toBe(`/projects/acme-webshop/scans/${SCAN_ID}`),
    );
    const post = api.calls.find((c) => c.method === "POST" && c.path === `${base}/scans`);
    expect(post?.body).toEqual({
      mode: "sast",
      upload_id: UPLOAD_ID,
      tools: ["opengrep", "trivy-sca", "trivy-secrets"],
    });
  });

  it("runs only the tools left checked", async () => {
    const { user, api } = setup(project(), {
      extra: { [`POST ${base}/scans`]: () => ({ status: 201, body: scan() }) },
    });
    await screen.findByText(".zip, .tar.gz or .tgz · up to 500 MB");
    await choose(archive());
    FakeXHR.last().respond(201, upload());
    await screen.findByText("SAST · 3 tools · acme-webshop-src.zip");
    const box = (name: RegExp) => screen.getByRole("checkbox", { name });
    await user.click(box(/Opengrep/));
    await user.click(box(/Trivy · dependencies/));
    await user.click(box(/Trivy · secrets/));
    expect(launchButton().disabled).toBe(true);
    await user.click(box(/Trivy · dependencies/));
    expect(screen.getByText("SAST · 1 tool · acme-webshop-src.zip")).toBeTruthy();
    await user.click(launchButton());
    await waitFor(() =>
      expect(api.calls.find((c) => c.method === "POST")?.body).toMatchObject({
        tools: ["trivy-sca"],
      }),
    );
  });

  it("leaves out the dependency scan until its database is there", async () => {
    let tools: typeof TOOL_LIST = TOOL_LIST.map((t) =>
      t.tool === "trivy-sca"
        ? { tool: t.tool, mode: t.mode, available: false, reason: "database_missing" as const }
        : t,
    );
    const { user } = setup(project(), {
      extra: {
        "GET /api/v1/scan-tools": () => ({ status: 200, body: { tools } }),
        [`POST ${base}/scans`]: () => ({ status: 409, body: { error: "tool_unavailable" } }),
      },
    });
    const sca = (await screen.findByRole("checkbox", {
      name: /^Trivy · dependencies\s*offline database, not downloaded yet$/,
    })) as HTMLInputElement;
    expect([sca.disabled, sca.checked]).toEqual([true, false]);
    expect(screen.getByText("SAST · 2 tools")).toBeTruthy();
    // A refused launch asks for the tools again: they changed.
    await screen.findByText(".zip, .tar.gz or .tgz · up to 500 MB");
    await choose(archive());
    FakeXHR.last().respond(201, upload());
    await screen.findByText("SAST · 2 tools · acme-webshop-src.zip");
    tools = TOOL_LIST;
    await user.click(launchButton());
    expect(await screen.findByText("SAST · 3 tools · acme-webshop-src.zip")).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toBe(
      "A selected tool is not available on this server.",
    );
  });

  it("says when the tools cannot be loaded", async () => {
    setup(project(), { extra: { "GET /api/v1/scan-tools": () => ({ status: 500 }) } });
    expect(
      await screen.findByText("The tools could not be loaded. Reload the page to try again."),
    ).toBeTruthy();
    expect(launchButton().disabled).toBe(true);
  });

  it("allows launching while the archive is still extracting", async () => {
    setup(project(), { stored: upload({ status: "extracting", extracted: undefined }) });
    await screen.findByText(".zip, .tar.gz or .tgz · up to 500 MB");
    await choose(archive());
    FakeXHR.last().respond(201, upload({ status: "uploaded" }));
    expect(await screen.findByText("Extracting safely…")).toBeTruthy();
    expect(screen.getByText("300 MB · uploaded")).toBeTruthy();
    expect(
      screen.getByText("You can launch the scan now. It waits until extraction finishes."),
    ).toBeTruthy();
    expect(
      screen.getByText("SAST · 3 tools · acme-webshop-src.zip (still extracting, the scan waits)"),
    ).toBeTruthy();
    expect(launchButton().disabled).toBe(false);
  });

  it("shows a rejected archive with its reason and blocks launch", async () => {
    setup(project(), {
      stored: upload({ status: "rejected", reject_reason: "unsafe_paths", extracted: undefined }),
    });
    await screen.findByText(".zip, .tar.gz or .tgz · up to 500 MB");
    await choose(archive("vendor-dump.zip", 212 << 20));
    FakeXHR.last().respond(201, upload({ status: "uploaded", file_name: "vendor-dump.zip" }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe(
      "Rejected: Unsafe paths. The archive contains entries that point outside its folder (for example ../../etc). Nothing was extracted.",
    );
    expect(screen.getByRole("button", { name: "Choose another file" })).toBeTruthy();
    expect(launchButton().disabled).toBe(true);
  });

  it("refuses a file over the limit without sending it", async () => {
    setup(project());
    await screen.findByText(".zip, .tar.gz or .tgz · up to 500 MB");
    await choose(archive("acme-full-history.zip", 734 << 20));
    expect(await screen.findByText("734 MB · not sent")).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toBe(
      "This file is over 500 MB. It was not uploaded. Remove build output or dependency folders and try again.",
    );
    expect(FakeXHR.all).toHaveLength(0);
  });

  it("keeps the file after a network error so Retry can resend it", async () => {
    const { user } = setup(project());
    await screen.findByText(".zip, .tar.gz or .tgz · up to 500 MB");
    await choose(archive());
    const first = FakeXHR.last();
    first.progress(123 << 20, 300 << 20);
    first.fail();
    expect(await screen.findByText("Upload stopped at 41%")).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toBe(
      "The upload was interrupted. Check your connection and try again.",
    );
    await user.click(screen.getByRole("button", { name: "Retry upload" }));
    expect(FakeXHR.all).toHaveLength(2);
    expect(FakeXHR.last().url).toBe(first.url);
  });

  it("explains a file the server refuses as not an archive", async () => {
    setup(project());
    await screen.findByText(".zip, .tar.gz or .tgz · up to 500 MB");
    await choose(archive("notes.zip", 2048));
    FakeXHR.last().respond(400, { error: "unsupported_archive" });
    expect(await screen.findByText("2 KB · not uploaded")).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toBe(
      "This file is not a zip or tar.gz archive. It was not uploaded. Choose a .zip, .tar.gz or .tgz file.",
    );
  });

  it("goes back to the drop zone when the upload is cancelled", async () => {
    const { user } = setup(project());
    await screen.findByText(".zip, .tar.gz or .tgz · up to 500 MB");
    await choose(archive());
    FakeXHR.last().progress(1 << 20, 300 << 20);
    await user.click(await screen.findByRole("button", { name: "Cancel upload" }));
    expect(await screen.findByText("Drop a source archive here")).toBeTruthy();
  });

  it("shows launch errors above the launch bar", async () => {
    const { user } = setup(project(), {
      extra: { [`POST ${base}/scans`]: () => ({ status: 409, body: { error: "upload_used" } }) },
    });
    await screen.findByText(".zip, .tar.gz or .tgz · up to 500 MB");
    await choose(archive());
    FakeXHR.last().respond(201, upload());
    await screen.findByText("Ready");
    await user.click(launchButton());
    expect(
      await screen.findByText(
        "This upload is already used by another scan. Upload the code again for a new scan.",
      ),
    ).toBeTruthy();
  });

  it("needs at least one tool", async () => {
    const { user } = setup(project());
    await screen.findByText(".zip, .tar.gz or .tgz · up to 500 MB");
    await choose(archive());
    FakeXHR.last().respond(201, upload());
    await screen.findByText("Ready");
    for (const tool of await screen.findAllByRole("checkbox")) await user.click(tool);
    expect(screen.getByText("SAST · 0 tools · acme-webshop-src.zip")).toBeTruthy();
    expect(launchButton().disabled).toBe(true);
  });

  it("is not available to Viewers or on archived projects", async () => {
    setup(project({ my_role: "viewer" }));
    expect(
      await screen.findByText(
        "Your role in this project does not allow launching scans. A Manager or Analyst can.",
      ),
    ).toBeTruthy();
    expect(screen.queryByText("Drop a source archive here")).toBeNull();
  });

  it("tells archived projects to restore first", async () => {
    setup(project({ archived_at: "2026-12-20T10:00:00Z" }));
    const notice = await screen.findByText("This project is archived. Restore it to launch scans.");
    expect(
      within(notice.closest("[role=alert]") as HTMLElement).getByText(/archived/),
    ).toBeTruthy();
    expect(screen.queryByText("Drop a source archive here")).toBeNull();
  });
});
