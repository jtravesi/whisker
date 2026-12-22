// Types, labels and validation shared by the project screens
// (designs: ProjectsStates, ProjectPage, ProjectMembers, ProjectSettings,
// ProjectDialogs). Behaviour: docs/specs.md, F-002.

import type { components } from "../../api/schema.gen.ts";

export type Project = components["schemas"]["Project"];
export type Member = components["schemas"]["ProjectMember"];
export type MemberUser = components["schemas"]["MemberUser"];
export type ProjectRole = components["schemas"]["ProjectRole"];
export type EffectiveRole = components["schemas"]["EffectiveProjectRole"];
export type ReportLanguage = components["schemas"]["ReportLanguage"];
export type CvssVersion = components["schemas"]["CvssVersion"];

export const NAME_PATTERN = /^[a-z0-9-]{3,64}$/;
export const NAME_ERROR = "Use 3–64 lowercase letters, digits or hyphens.";
export const DESCRIPTION_MAX = 500;
/** The description counter appears from this length (design: ProjectsStates). */
export const DESCRIPTION_COUNTER_FROM = 450;
export const SEARCH_MIN = 2;
export const SEARCH_MAX = 64;

export const ROLES: ProjectRole[] = ["manager", "analyst", "viewer"];

export const ROLE_LABELS: Record<EffectiveRole, string> = {
  manager: "Manager",
  analyst: "Analyst",
  viewer: "Viewer",
  admin: "Admin",
};

/** Under the role select of the Change role dialog (F-001 roles table). */
export const ROLE_HINTS: Record<ProjectRole, string> = {
  manager: "Managers can also edit settings, manage members, and archive or delete the project.",
  analyst:
    "Analysts can upload code, run scans and triage findings, but cannot change settings or members.",
  viewer:
    "Viewers can see findings, scans, members and settings, but cannot upload, scan or triage.",
};

export const LANGUAGE_LABELS: Record<ReportLanguage, string> = { en: "English", es: "Español" };
export const CVSS_LABELS: Record<CvssVersion, string> = { "4.0": "CVSS 4.0", "3.1": "CVSS 3.1" };

/**
 * Managers and admins change the project; everyone else reads it. An admin
 * who is also a member has their member role in my_role, but keeps every
 * permission (F-001), so the global role decides too.
 */
export function canManage(
  p: Pick<Project, "my_role">,
  me: { global_role: "admin" | "user" },
): boolean {
  return me.global_role === "admin" || p.my_role === "manager" || p.my_role === "admin";
}

/** Analysts and above upload code, launch and cancel scans, and triage (F-001). */
export function canAnalyse(
  p: Pick<Project, "my_role">,
  me: { global_role: "admin" | "user" },
): boolean {
  return canManage(p, me) || p.my_role === "analyst";
}

export function isArchived(p: Pick<Project, "archived_at">): boolean {
  return Boolean(p.archived_at);
}

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** "02 Dec 2026", local date (designs: ProjectMembers, ProjectSettings). */
export function formatDate(iso: string): string {
  const d = new Date(iso);
  return `${String(d.getDate()).padStart(2, "0")} ${MONTHS[d.getMonth()]} ${d.getFullYear()}`;
}

/** The name a member is shown by: display name, or username when empty. */
export function memberName(u: Pick<MemberUser, "display_name" | "username">): string {
  return u.display_name.trim() || u.username;
}

// Contract error codes (docs/api/openapi.yaml) in the designs' tone.
const ERRORS: Record<string, string> = {
  name_taken: "A project with this name already exists.",
  archived: "This project is archived and read-only.",
  not_archived: "Only an archived project can be deleted.",
  last_manager: "A project needs at least one Manager.",
  already_member: "This user is already a member of the project.",
  invalid_user: "This user cannot be added. Only active users can be members.",
  confirm_mismatch: "Type the name exactly as shown.",
  forbidden: "Your role in this project does not allow this change.",
  "not found": "This project or member no longer exists.",
};

/** The error code of a failed API response body, or "". */
export function errorCode(body: unknown): string {
  return typeof body === "object" && body && "error" in body ? String(body.error) : "";
}

export function errorText(body: unknown): string {
  return ERRORS[errorCode(body)] ?? "The change could not be saved. Try again.";
}
