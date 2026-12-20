// Display helpers for the Users and Audit log screens (designs: Users,
// AuditLog). Labels follow the wording the designs use.

import type { components } from "../../api/schema.gen.ts";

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
};

const ROLE_LABELS: Record<string, string> = { admin: "Admin", user: "User" };

/** Action column text, e.g. "Role changed: User → Admin". */
export function actionLabel(e: Pick<AuditEvent, "action" | "details">): string {
  const base = ACTION_LABELS[e.action] ?? e.action;
  if (e.action === "role_changed") {
    const from = ROLE_LABELS[String(e.details.from)];
    const to = ROLE_LABELS[String(e.details.to)];
    if (from && to) return `${base}: ${from} → ${to}`;
  }
  return base;
}
