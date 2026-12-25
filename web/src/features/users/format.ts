// Display helpers for the Users and Audit log screens (designs: Users,
// AuditLog). Labels follow the wording the designs use.

import type { components } from "../../api/schema.gen.ts";
import { STATUS_LABELS, TEXT_FIELDS, TEXT_LABELS } from "../findings/format.ts";
import { hostText, THIS_COMPUTER } from "../targets/format.ts";

export type User = components["schemas"]["User"];
export type AuditEvent = components["schemas"]["AuditEvent"];

const pad = (n: number) => String(n).padStart(2, "0");
const hhmm = (d: Date) => `${pad(d.getHours())}:${pad(d.getMinutes())}`;
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** "Today 21:38", "Yesterday 10:15", "12 Nov 2026" or "Never", local time. */
export function formatLastLogin(iso: string | undefined, now = new Date()): string {
  if (!iso) return "Never";
  const d = new Date(iso);
  const day = (x: Date) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
  const diff = Math.round((day(now) - day(d)) / 86_400_000);
  if (diff === 0) return `Today ${hhmm(d)}`;
  if (diff === 1) return `Yesterday ${hhmm(d)}`;
  return `${d.getDate()} ${MONTHS[d.getMonth()]} ${d.getFullYear()}`;
}

/** Local time of a lock end, as in "Locked until 22:57". */
export function lockTime(iso: string | undefined): string {
  return iso ? hhmm(new Date(iso)) : "";
}

/** "2026-12-19 21:38:04" in UTC (design: AuditLog, "Time (UTC)"). */
export function formatUtc(iso: string): string {
  return new Date(iso).toISOString().replace("T", " ").slice(0, 19);
}

export const ACTION_LABELS: Record<string, string> = {
  login: "Sign-in",
  logout: "Sign-out",
  account_locked: "Account locked",
  account_unlocked: "Account unlocked",
  user_created: "User created",
  bootstrap_admin_created: "First admin created",
  password_changed: "Password changed",
  password_reset: "Password reset",
  mfa_enrolled: "MFA enabled",
  mfa_disabled: "MFA disabled",
  mfa_reset: "MFA reset",
  user_updated: "User updated",
  role_changed: "Role changed",
  user_disabled: "User disabled",
  user_enabled: "User enabled",
  project_created: "Project created",
  project_updated: "Project updated",
  project_archived: "Project archived",
  project_restored: "Project restored",
  project_deleted: "Project deleted",
  member_added: "Member added",
  member_role_changed: "Member role changed",
  member_removed: "Member removed",
  code_uploaded: "Code uploaded",
  upload_rejected: "Upload rejected",
  code_deleted: "Code deleted",
  scan_launched: "Scan launched",
  scan_cancelled: "Scan cancelled",
  target_added: "Target added",
  target_updated: "Target updated",
  target_deleted: "Target deleted",
  target_authorised: "Authorisation recorded",
  target_authorisation_ended: "Authorisation ended by a wider scope",
  test_user_added: "Test user added",
  test_user_updated: "Test user updated",
  test_user_deleted: "Test user deleted",
  login_test_started: "Login test started",
  login_test_finished: "Login test finished",
  private_address_requested: "Private address requested",
  private_address_approved: "Private address approved",
  private_address_refused: "Private address refused",
  private_address_revoked: "Private address revoked",
  vulnerability_status_changed: "Finding status changed",
  vulnerability_commented: "Finding commented",
  vulnerability_texts_edited: "Finding texts edited",
  vulnerability_texts_restored: "Finding texts restored",
  vulnerability_score_adjusted: "Finding score adjusted",
  vulnerability_score_restored: "Finding score restored",
};

/** Rejection reasons of uploads, as F-003 words them. */
const UPLOAD_REASON_LABELS: Record<string, string> = {
  too_large: "Too large",
  too_many_files: "Too many files",
  unsupported: "Unsupported or corrupt archive",
  unsafe_paths: "Unsafe paths",
};

const LOGIN_TEST_LABELS: Record<string, string> = {
  passed: "passed",
  not_confirmed: "not confirmed",
  failed: "failed",
  cancelled: "cancelled",
};

const VULNERABILITY_STATUS_LABELS: Record<string, string> = STATUS_LABELS;

const ROLE_LABELS: Record<string, string> = { admin: "Admin", user: "User" };
const PROJECT_ROLE_LABELS: Record<string, string> = {
  manager: "Manager",
  analyst: "Analyst",
  viewer: "Viewer",
};

/**
 * Action column text, e.g. "Role changed: User → Admin". The design has no
 * project column, so project events name the project here, as in
 * "Project created: acme-webshop", "Member added to acme-webshop as Viewer"
 * or "Member role changed in acme-webshop: Analyst → Manager". Upload events
 * add the file name or the rejection reason, scan events the scan number,
 * triage events the statuses, target events the target, test user events also
 * the test user, login test events how it ended, and private address events also the address and its host.
 */
export function actionLabel(
  e: Pick<AuditEvent, "action" | "details" | "project" | "reason">,
): string {
  const base = ACTION_LABELS[e.action] ?? e.action;
  if (e.action === "role_changed") {
    const from = ROLE_LABELS[String(e.details.from)];
    const to = ROLE_LABELS[String(e.details.to)];
    if (from && to) return `${base}: ${from} → ${to}`;
  }
  const project = e.project?.name;
  if (!project) return base;
  if (e.action === "member_role_changed") {
    const from = PROJECT_ROLE_LABELS[String(e.details.from)];
    const to = PROJECT_ROLE_LABELS[String(e.details.to)];
    if (from && to) return `${base} in ${project}: ${from} → ${to}`;
  }
  if (e.action === "member_added") {
    const role = PROJECT_ROLE_LABELS[String(e.details.role)];
    return role ? `${base} to ${project} as ${role}` : `${base} to ${project}`;
  }
  if (e.action === "member_removed" || e.action === "code_deleted")
    return `${base} from ${project}`;
  if (e.action === "code_uploaded") {
    const file = e.details.file_name;
    return typeof file === "string" ? `${base} to ${project}: ${file}` : `${base} to ${project}`;
  }
  if (e.action === "upload_rejected") {
    const reason = UPLOAD_REASON_LABELS[e.reason ?? ""];
    return reason ? `${base} in ${project}: ${reason}` : `${base} in ${project}`;
  }
  if (e.action === "scan_launched" || e.action === "scan_cancelled") {
    const n = e.details.number;
    return typeof n === "number" ? `${base} in ${project}: #${n}` : `${base} in ${project}`;
  }
  if (e.action.startsWith("test_user_") || e.action.startsWith("login_test_")) {
    const { target_name: target, test_user_name: user, result } = e.details;
    if (typeof target !== "string" || typeof user !== "string") return `${base} in ${project}`;
    const ended = LOGIN_TEST_LABELS[String(result)];
    return `${base} in ${project}: ${user} (${target})${ended ? `, ${ended}` : ""}`;
  }
  if (e.action.startsWith("target_") || e.action.startsWith("private_address_")) {
    const { target_name: target, address, host, port } = e.details;
    const where = typeof target === "string" ? `${base} in ${project}: ${target}` : base;
    return typeof address === "string" && typeof host === "string" && typeof port === "number"
      ? `${where}, ${address === THIS_COMPUTER ? "this computer" : address} (${hostText({ host, port })})`
      : where;
  }
  if (e.action === "vulnerability_status_changed") {
    const from = VULNERABILITY_STATUS_LABELS[String(e.details.from)];
    const to = VULNERABILITY_STATUS_LABELS[String(e.details.to)];
    return from && to ? `${base} in ${project}: ${from} → ${to}` : `${base} in ${project}`;
  }
  if (e.action === "vulnerability_texts_edited" || e.action === "vulnerability_texts_restored") {
    const { texts } = e.details;
    const names = TEXT_FIELDS.filter((f) => Array.isArray(texts) && texts.includes(f));
    return names.length > 0
      ? `${base} in ${project}: ${names.map((f) => TEXT_LABELS[f]).join(", ")}`
      : `${base} in ${project}`;
  }
  if (e.action === "vulnerability_score_adjusted" || e.action === "vulnerability_score_restored") {
    const { cvss_version: version, from, to } = e.details;
    return typeof version === "string" && typeof from === "number" && typeof to === "number"
      ? `${base} in ${project}: CVSS ${version} ${from.toFixed(1)} → ${to.toFixed(1)}`
      : `${base} in ${project}`;
  }
  if (e.action === "vulnerability_commented") return `${base} in ${project}`;
  return `${base}: ${project}`;
}
