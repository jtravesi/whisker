// Scan fixtures for component tests (shapes from docs/api/openapi.yaml).
import { vi } from "vitest";

import type {
  CodeUpload,
  ProjectCode,
  Scan,
  ScanJob,
  ScanToolInfo,
} from "../features/scans/format.ts";
import { PROJECT_ID } from "./projects.ts";

/** Overrides where undefined removes an optional field (exactOptionalPropertyTypes). */
export type Overrides<T> = { [K in keyof T]?: T[K] | undefined };

export function merge<T extends object>(base: T, overrides: Overrides<T>): T {
  const merged = Object.entries({ ...base, ...overrides }).filter(([, v]) => v !== undefined);
  return Object.fromEntries(merged) as T;
}

export const SCAN_ID = "5c1c2b1e-0000-4000-8000-0000000000c1";
export const UPLOAD_ID = "4b1c2b1e-0000-4000-8000-0000000000b1";

export function job(overrides: Overrides<ScanJob> = {}): ScanJob {
  return merge<ScanJob>(
    {
      tool: "opengrep",
      status: "done",
      findings: 52,
      files: { scanned: 4180, skipped: 31, errors: 2 },
      started_at: "2026-12-19T18:02:00Z",
      finished_at: "2026-12-19T18:08:00Z",
    },
    overrides,
  );
}

/** The tools for code and the one for targets, all available. */
export const TOOL_LIST: ScanToolInfo[] = [
  { tool: "opengrep", mode: "sast", available: true },
  {
    tool: "trivy-sca",
    mode: "sast",
    available: true,
    database_updated_at: "2026-12-19T06:00:00Z",
  },
  { tool: "trivy-secrets", mode: "sast", available: true },
  { tool: "zap", mode: "black_box", available: true, time_limit_seconds: 7200 },
  { tool: "zap", mode: "gray_box", available: true, time_limit_seconds: 7200 },
  { tool: "opengrep", mode: "white_box", available: true, required: true },
  {
    tool: "trivy-sca",
    mode: "white_box",
    available: true,
    database_updated_at: "2026-12-19T06:00:00Z",
  },
  { tool: "trivy-secrets", mode: "white_box", available: true },
  {
    tool: "zap",
    mode: "white_box",
    available: true,
    required: true,
    time_limit_seconds: 7200,
  },
];

export function scaJob(overrides: Overrides<ScanJob> = {}): ScanJob {
  return job({
    tool: "trivy-sca",
    findings: 19,
    files: undefined,
    manifests: 3,
    database_updated_at: "2026-12-19T06:00:00Z",
    ...overrides,
  });
}

export function secretsJob(overrides: Overrides<ScanJob> = {}): ScanJob {
  return job({ tool: "trivy-secrets", findings: 3, files: undefined, ...overrides });
}

export function scan(overrides: Overrides<Scan> = {}): Scan {
  return merge<Scan>(
    {
      id: SCAN_ID,
      project_id: PROJECT_ID,
      number: 13,
      mode: "sast",
      status: "done",
      upload: { id: UPLOAD_ID, file_name: "acme-webshop-src.zip" },
      tools: ["opengrep"],
      launched_by: { id: "6f1c2b1e-0000-4000-8000-000000000002", username: "jdoe" },
      created_at: "2026-12-19T18:01:00Z",
      started_at: "2026-12-19T18:02:00Z",
      finished_at: "2026-12-19T18:08:00Z",
      jobs: [job()],
    },
    overrides,
  );
}

/** A black box scan of a target, which has no upload. */
export function targetScan(overrides: Overrides<Scan> = {}): Scan {
  return scan({
    mode: "black_box",
    upload: undefined,
    target: {
      id: "7a1c2b1e-0000-4000-8000-0000000000d1",
      name: "staging-shop",
      start_url: "https://staging.example.com/",
      scope: {
        hosts: [{ host: "staging.example.com", port: 443 }],
        sign_in_hosts: [],
        allowed_paths: [],
        excluded_paths: ["/logout"],
      },
      max_requests_per_second: 10,
      accept_invalid_certificates: false,
      authorisation: {
        id: "7a1c2b1e-0000-4000-8000-0000000000e1",
        reference: "",
        recorded_by: { id: "6f1c2b1e-0000-4000-8000-000000000002", username: "jdoe" },
        recorded_at: "2026-12-18T10:00:00Z",
      },
    },
    intensity: "passive",
    tools: ["zap"],
    jobs: [job({ tool: "zap", findings: 6, files: undefined })],
    ...overrides,
  });
}

/** A gray box scan, signed in as Customer. */
export function grayScan(overrides: Overrides<Scan> = {}): Scan {
  return targetScan({
    mode: "gray_box",
    test_user: {
      id: "7a1c2b1e-0000-4000-8000-0000000000e1",
      name: "Customer",
      method: "login_page",
    },
    ...overrides,
  });
}

/** A white box scan of source code and a target, without signing in. */
export function whiteScan(overrides: Overrides<Scan> = {}): Scan {
  return targetScan({
    mode: "white_box",
    upload: { id: UPLOAD_ID, file_name: "acme-webshop-src.zip" },
    tools: ["opengrep", "zap", "trivy-secrets"],
    jobs: [job(), job({ tool: "zap", findings: 6, files: undefined }), secretsJob()],
    ...overrides,
  });
}

export function upload(overrides: Overrides<CodeUpload> = {}): CodeUpload {
  return merge<CodeUpload>(
    {
      id: UPLOAD_ID,
      project_id: PROJECT_ID,
      file_name: "acme-webshop-src.zip",
      size: 300 << 20,
      sha256: "0".repeat(64),
      format: "zip",
      status: "ready",
      uploaded_by: { id: "6f1c2b1e-0000-4000-8000-000000000002", username: "jdoe" },
      created_at: "2026-12-19T18:00:00Z",
      extracted: {
        files: 4218,
        bytes: 312 << 20,
        skipped: { symlinks: 0, hardlinks: 0, special: 0 },
      },
    },
    overrides,
  );
}

export function projectCode(overrides: Overrides<ProjectCode> = {}): ProjectCode {
  return merge<ProjectCode>(
    {
      archives: 6,
      bytes: 1.4 * 1024 ** 3,
      retention_days: 30,
      max_archive_bytes: 500 << 20,
    },
    overrides,
  );
}

/**
 * Stand-in for XMLHttpRequest (the archive upload): records each request and
 * lets the test drive progress and the outcome.
 */
export class FakeXHR {
  static all: FakeXHR[] = [];
  method = "";
  url = "";
  headers: Record<string, string> = {};
  body: unknown = null;
  status = 0;
  responseText = "";
  upload: { onprogress: ((e: ProgressEvent) => void) | null } = { onprogress: null };
  onload: (() => void) | null = null;
  onerror: (() => void) | null = null;
  onabort: (() => void) | null = null;
  ontimeout: (() => void) | null = null;

  constructor() {
    FakeXHR.all.push(this);
  }
  open(method: string, url: string) {
    this.method = method;
    this.url = url;
  }
  setRequestHeader(name: string, value: string) {
    this.headers[name] = value;
  }
  send(body: unknown) {
    this.body = body;
  }
  abort() {
    this.onabort?.();
  }
  progress(loaded: number, total: number) {
    this.upload.onprogress?.({ loaded, total, lengthComputable: true } as ProgressEvent);
  }
  respond(status: number, body: unknown) {
    this.status = status;
    this.responseText = JSON.stringify(body);
    this.onload?.();
  }
  fail() {
    this.onerror?.();
  }

  static install() {
    FakeXHR.all = [];
    vi.stubGlobal("XMLHttpRequest", FakeXHR);
  }
  static last(): FakeXHR {
    const x = FakeXHR.all.at(-1);
    if (!x) throw new Error("no upload request was sent");
    return x;
  }
}
