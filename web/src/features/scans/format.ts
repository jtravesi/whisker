// Types, labels and formatting shared by the scan screens (designs: ScanNew,
// Scans, ScanDetail, ScanDialogs, iteration 1d). Behaviour: docs/specs.md,
// F-003 and F-004.

import type { components } from "../../api/schema.gen.ts";
import { formatDate } from "../projects/format.ts";

export type Scan = components["schemas"]["Scan"];
export type ScanJob = components["schemas"]["ScanJob"];
export type CodeRoutes = NonNullable<ScanJob["routes"]>;
export type ScanRoute = components["schemas"]["ScanRoute"];
export type UnresolvedRouteReason = components["schemas"]["UnresolvedRouteReason"];
export type ScanTool = components["schemas"]["ScanTool"];
export type ScanIntensity = components["schemas"]["ScanIntensity"];
export type ScanPhase = NonNullable<ScanJob["phase"]>;
export type BlockedReason = components["schemas"]["BlockedReason"];
export type ScanMode = components["schemas"]["ScanMode"];
export type ScanStatus = components["schemas"]["ScanStatus"];
export type ScanJobStatus = components["schemas"]["ScanJobStatus"];
export type ScanJobFailReason = components["schemas"]["ScanJobFailReason"];
export type CodeUpload = components["schemas"]["CodeUpload"];
export type RejectReason = components["schemas"]["CodeUploadRejectReason"];
export type ProjectCode = components["schemas"]["ProjectCode"];
export type ScanToolInfo = components["schemas"]["ScanToolInfo"];
export type DeletedCode = components["schemas"]["DeletedCode"];

export const PAGE_SIZE = 50;

/** Archive types the file picker offers (F-003); the server checks the content. */
export const ACCEPT = ".zip,.tar.gz,.tgz";

export const STATUS_LABELS: Record<ScanStatus, string> = {
  queued: "Queued",
  running: "Running",
  done: "Done",
  failed: "Failed",
  cancelled: "Cancelled",
};

export const MODE_LABELS: Record<ScanMode, string> = {
  sast: "SAST only",
  black_box: "Black box",
  gray_box: "Gray box",
  white_box: "White box",
};
/** The mode as the New scan launch bar names it. */
export const MODE_SHORT: Record<ScanMode, string> = {
  sast: "SAST",
  black_box: "Black box",
  gray_box: "Gray box",
  white_box: "White box",
};

export const INTENSITY_LABELS: Record<ScanIntensity, string> = { passive: "Passive", full: "Full" };
/** What ZAP does, on its card (designs: ScanDetail03, ScanDetail04). */
export function zapKind(intensity: ScanIntensity, signsIn: boolean): string {
  const steps = intensity === "full" ? "rawl, passive and active scan" : "rawl and passive scan";
  return signsIn ? `Sign in, c${steps}` : `C${steps}`;
}
/** The same on New scan (designs: ScanNew03, ScanNew04). */
export const ZAP_STEPS: Record<ScanIntensity, string> = {
  passive: "Crawl and passive scan",
  full: "Crawl, passive scan and active scan",
};

export const PHASE_LABELS: Record<ScanPhase, string> = {
  signing_in: "Signing in",
  crawling: "Crawling",
  passive: "Passive scan",
  active: "Active scan",
};

/** The phases of a scan, in their order. */
export function phasesOf(intensity: ScanIntensity, signsIn: boolean): ScanPhase[] {
  return [
    ...(signsIn ? (["signing_in"] as const) : []),
    "crawling",
    "passive",
    ...(intensity === "full" ? (["active"] as const) : []),
  ];
}

/** " during the active scan", to end a sentence; nothing before the first phase. */
export function phaseText(phase: ScanPhase | undefined): string {
  if (!phase) return "";
  if (phase === "signing_in") return " while signing in";
  return phase === "crawling" ? " during the crawl" : ` during the ${phase} scan`;
}

const BLOCKED_REASONS: Record<BlockedReason, string> = {
  host_not_allowed: "Host or port not in scope",
  path_not_allowed: "Path not in scope",
  path_ambiguous: "Ambiguous path",
  method_not_allowed: "Method not allowed",
  host_mismatch: "Host differs from the connection",
  protocol_not_allowed: "Protocol not allowed",
  malformed: "Malformed request",
  too_large: "Request too large",
  address_not_allowed: "Address that can never be scanned",
  address_not_approved: "Private address not approved",
  sign_in_limit: "Too many requests to sign-in hosts",
};

export function blockedReasonText(reason: BlockedReason, passive: boolean): string {
  const text = BLOCKED_REASONS[reason];
  return reason === "method_not_allowed" && passive ? `${text} in a passive scan` : text;
}

export const SCAN_FAIL_LABELS: Record<NonNullable<Scan["fail_reason"]>, string> = {
  upload_rejected: "Upload rejected",
  tool_failed: "Tool failed",
};

/** Why a route of the code is not resolved (design: ScanDetail05). */
export const UNRESOLVED_ROUTES: Record<UnresolvedRouteReason, string> = {
  path: "The path is not a fixed text",
  code: "Its code is not in the upload",
  router: "The code does not say where its router is used",
};

export const JOB_FAILURES: Record<ScanJobFailReason, { label: string; hint: string }> = {
  timeout: { label: "Timeout", hint: "The scan ran longer than the configured limit." },
  out_of_memory: {
    label: "Out of memory",
    hint: "The tool used more memory than its container allows.",
  },
  tool_error: {
    label: "Tool error",
    hint: "The tool exited with an error. Its log is kept for admins.",
  },
  output_too_large: {
    label: "Output too large",
    hint: "The tool produced more results than whisker accepts from one job.",
  },
  target_unreachable: {
    label: "Target unreachable",
    hint: "whisker could not connect to the target.",
  },
  invalid_certificate: {
    label: "Invalid certificate",
    hint: "The certificate of the target is not valid.",
  },
  address_not_allowed: {
    label: "Address not allowed",
    hint: "The target now resolves to an address that is not approved.",
  },
  sign_in_failed: { label: "Could not sign in", hint: "Nothing was crawled." },
  session_lost: {
    label: "Session lost",
    hint: "ZAP stopped so it would not go on without a session.",
  },
};

/**
 * Upload rejection reasons (F-003). `detail` says what was wrong; the upload
 * panel adds what happened to the files, the scan page that no tool ran.
 */
export const REJECTIONS: Record<RejectReason, { label: string; detail: string }> = {
  too_large: {
    label: "Too large",
    detail: "The extracted content is over the size limit.",
  },
  too_many_files: {
    label: "Too many files",
    detail: "The archive holds more files than the limit allows.",
  },
  unsupported: {
    label: "Unsupported or corrupt archive",
    detail: "The archive is corrupt, encrypted, or not a zip or tar.gz file.",
  },
  unsafe_paths: {
    label: "Unsafe paths",
    detail: "The archive contains entries that point outside its folder.",
  },
};

/** The upload panel's sentence for a rejected archive (design: ScanNew, Rejected). */
export function rejectionText(reason: RejectReason): string {
  if (reason === "unsafe_paths") {
    return "The archive contains entries that point outside its folder (for example ../../etc). Nothing was extracted.";
  }
  return `${REJECTIONS[reason].detail} Nothing was kept.`;
}

/**
 * The scan tools, keyed by the contract's ScanTool enum (design: ScanNew,
 * Tools). `label` tells the two Trivy tools apart where there is no kind
 * next to the name, as in the notices.
 */
export const TOOLS: Record<
  ScanTool,
  { name: string; label: string; kind: string; line: string; filesHint?: string }
> = {
  opengrep: {
    name: "Opengrep",
    label: "Opengrep",
    kind: "Code analysis",
    line: "rules for Express, and generic ones for JavaScript/TypeScript, Python, Java, PHP and Go",
    filesHint:
      "Skipped: over the file size limit, minified, or in dependency folders such as node_modules.",
  },
  "trivy-sca": {
    name: "Trivy",
    label: "Trivy (dependencies)",
    kind: "Dependencies",
    line: "offline database",
  },
  "trivy-secrets": {
    name: "Trivy",
    label: "Trivy (secrets)",
    kind: "Secrets",
    line: "stored redacted, the full value is never kept",
  },
  zap: {
    name: "ZAP",
    label: "ZAP",
    kind: "Web application",
    line: "crawl and passive scan, or also an active scan",
  },
};

/** A tool's line on New scan: "offline database, updated 19 Dec 2026". */
export function toolLine(t: ScanToolInfo): string {
  const { line } = TOOLS[t.tool];
  if (!t.available) return `${line}, not downloaded yet`;
  return t.database_updated_at ? `${line}, updated ${formatDate(t.database_updated_at)}` : line;
}

export function isActive(status: ScanStatus): boolean {
  return status === "queued" || status === "running";
}

/** After the name of an archive, in the launch bar. */
export const STILL_EXTRACTING = " (still extracting, the scan waits)";

/** An upload a scan can still be launched on (it may still be extracting). */
export function isUsable(u: Pick<CodeUpload, "status" | "files_deleted_at">): boolean {
  return u.status !== "rejected" && !u.files_deleted_at;
}

/** The host of a target's start URL, which is how the designs name it. */
export function siteName(url: string): string {
  return URL.canParse(url) ? new URL(url).hostname : url;
}

/** What a scan ran on: the archive of its code, the site of its target or both. */
export function inputNames(scan: Pick<Scan, "upload" | "target">): string[] {
  return [
    ...(scan.upload ? [scan.upload.file_name] : []),
    ...(scan.target ? [siteName(scan.target.start_url)] : []),
  ];
}

/** The findings column: blank while the scan runs, else the sum of its jobs. */
export function totalFindings(scan: Pick<Scan, "status" | "jobs">): number | null {
  if (isActive(scan.status)) return null;
  return scan.jobs.reduce((n, j) => n + (j.findings ?? 0), 0);
}

/** "Opengrep", "Opengrep and Trivy", "A, B and C". */
export function listNames(list: string[]): string {
  if (list.length <= 1) return list.join("");
  return `${list.slice(0, -1).join(", ")} and ${list.at(-1) ?? ""}`;
}

const nf = new Intl.NumberFormat("en-US");

export function formatCount(n: number): string {
  return nf.format(n);
}

/** "300 MB", "1.4 GB" (binary units, as the size limits are set). */
export function formatBytes(n: number): string {
  const KB = 1024;
  const MB = KB * 1024;
  const GB = MB * 1024;
  if (n < KB) return `${n} B`;
  if (n < MB) return `${Math.round(n / KB)} KB`;
  if (n < GB) {
    const mb = n / MB;
    return `${mb < 10 ? Number(mb.toFixed(1)) : Math.round(mb)} MB`;
  }
  return `${Number((n / GB).toFixed(1))} GB`;
}

/** "4,180 files scanned · 31 skipped · 2 with errors" (design: ScanDetail). */
export function filesLine(files: NonNullable<ScanJob["files"]>): string {
  return `${formatCount(files.scanned)} files scanned · ${formatCount(files.skipped)} skipped · ${formatCount(files.errors)} with errors`;
}

/** "From 3 lockfiles" (design: ScanDetail). */
export function lockfilesLine(n: number): string {
  return `From ${formatCount(n)} ${n === 1 ? "lockfile" : "lockfiles"}`;
}

/** "6 min", "1 h 12 min" between two instants; "under 1 min" when shorter. */
export function formatDuration(fromIso: string, toIso: string): string {
  const minutes = Math.floor((Date.parse(toIso) - Date.parse(fromIso)) / 60000);
  if (minutes < 1) return "under 1 min";
  const h = Math.floor(minutes / 60);
  const m = minutes % 60;
  if (h === 0) return `${m} min`;
  return m ? `${h} h ${m} min` : `${h} h`;
}

/** "40 s", "2 min 5 s". */
export function formatSeconds(seconds: number): string {
  if (seconds < 60) return `${seconds} s`;
  if (seconds >= 3600)
    return `${Math.floor(seconds / 3600)} h ${Math.floor((seconds % 3600) / 60)} min`;
  return `${Math.floor(seconds / 60)} min ${seconds % 60} s`;
}

/** "18:02", local time. */
export function hhmm(d: Date): string {
  return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
}

/** "19 Dec 2026, 18:02", local time (design: ScanDetail, Cancelled scan). */
export function formatAbsolute(iso: string): string {
  return `${formatDate(iso)}, ${hhmm(new Date(iso))}`;
}

/** "Today, 08:12" or "19 Dec 2026, 18:02", local time (designs: Scans, ScanDetail). */
export function formatDateTime(iso: string, now: Date = new Date()): string {
  const d = new Date(iso);
  if (d.toDateString() === now.toDateString()) return `Today, ${hhmm(d)}`;
  return formatAbsolute(iso);
}

// Contract error codes of launch and cancel (docs/api/openapi.yaml), in the
// tone of the 1b error notice (design: ScanNew, Launch errors).
const ERRORS: Record<string, string> = {
  upload_unavailable: "This upload was rejected. Choose another archive.",
  upload_used: "This upload is already used by another scan. Upload the code again for a new scan.",
  archived: "This project is archived. Restore it to launch scans.",
  invalid_upload: "This upload no longer exists. Upload the code again.",
  tool_unavailable: "A selected tool is not available on this server.",
  target_not_authorised:
    "Testing the current scope of this target is not authorised. A Manager must record it.",
  target_changed:
    "The target changed while this page was open. This is its scope now: check it and launch again.",
  target_not_checked:
    "The hosts of this target have not been checked. A Manager must edit it and save it again.",
  address_not_approved: "This target has a private address without the approval of an admin.",
  login_test_not_passed:
    "The last login test of this test user is not passed. Test the login and launch again.",
  test_user_changed:
    "The test user changed while this page was open. This is how it is now: check it and launch again.",
  test_user_outdated:
    "The target has changed since the credentials of this test user were typed. A Manager must type them again.",
  credentials_unreadable:
    "The credentials of this test user cannot be read, because the key of whisker changed. A Manager must type them again.",
  certificate_expired:
    "The client certificate of this test user has expired. A Manager must replace it.",
  scan_finished: "This scan has already finished.",
  forbidden: "Your role in this project does not allow this.",
  "not found": "This scan or project no longer exists.",
};

export function scanErrorText(code: string, fallback: string): string {
  return ERRORS[code] ?? fallback;
}

/**
 * The status code of the start URL of a target that only gave errors, if the
 * scan kept what it found: it may have missed flaws.
 */
export function startError(scan: Scan): number | null {
  const job = scan.jobs.find((j) => j.start_error && (j.status === "done" || j.partial));
  return job?.start_error ?? null;
}

/** What to do about it. */
export function startErrorAdvice(status: number): string {
  if ([401, 403, 406, 407, 408, 429, 451].includes(status))
    return "The application may be refusing whisker, so this scan may have missed its flaws. Check that it lets whisker in, and scan again.";
  if (status >= 500)
    return "The application failed, so this scan may have missed its flaws. Check that it works, and scan again.";
  return "This scan may have missed flaws. Check the start URL of the target, and scan again.";
}
