// What a change lets a scan reach that it could not reach before, for the
// warnings of the target form (docs/specs.md, F-002). The API decides: this
// follows Scope.Widened in backend/internal/scope/scope.go.

import type { components } from "../../api/schema.gen.ts";

export type Scope = components["schemas"]["TargetScope"];
export type Host = components["schemas"]["TargetHost"];
export type ScopeChange = components["schemas"]["TargetScopeChange"];

export const sameHost = (a: Host, b: Host) => a.host === b.host && a.port === b.port;

/** Whether prefix is path or a folder above it, in whole segments. */
function covers(prefix: string, path: string): boolean {
  return prefix === "/" || path === prefix || path.startsWith(`${prefix}/`);
}

const coversFold = (prefix: string, path: string) =>
  covers(prefix.toLowerCase(), path.toLowerCase());

export function widened(from: Scope, to: Scope): ScopeChange[] {
  const out: ScopeChange[] = to.hosts
    .filter((h) => !from.hosts.some((x) => sameHost(x, h)))
    .map((host) => ({ kind: "host_added", host }));
  for (const host of to.sign_in_hosts) {
    if (![...from.sign_in_hosts, ...from.hosts].some((x) => sameHost(x, host)))
      out.push({ kind: "sign_in_host_added", host });
  }
  if (from.allowed_paths.length > 0 && !from.allowed_paths.includes("/")) {
    if (to.allowed_paths.length === 0) out.push({ kind: "allowed_paths_removed" });
    for (const path of to.allowed_paths) {
      if (!from.allowed_paths.some((p) => covers(p, path)))
        out.push({ kind: "allowed_path_added", path });
    }
  }
  for (const path of from.excluded_paths) {
    if (!to.excluded_paths.some((p) => coversFold(p, path)))
      out.push({ kind: "excluded_path_removed", path });
  }
  return out;
}

/** A host as whisker stores it, near enough for the preview. */
export function tidyHost(name: string, port: string): Host {
  const host = name
    .trim()
    .toLowerCase()
    .replace(/^\[(.*)\]$/, "$1")
    .replace(/\.$/, "");
  return { host, port: tidyNumber(port) };
}

/** A path as whisker stores it, near enough for the preview. */
export function tidyPath(path: string): string {
  const p = path.trim();
  return p.length > 1 ? p.replace(/\/$/, "") : p;
}

/** A whole number, or 0, which no field accepts. */
export function tidyNumber(s: string): number {
  return /^\d{1,9}$/.test(s.trim()) ? Number(s) : 0;
}

/** The host and port of a start URL, or null while it is not a valid one. */
export function startHost(url: string): Host | null {
  if (!/^https?:\/\/[^/]/i.test(url.trim())) return null;
  try {
    const u = new URL(url.trim());
    return tidyHost(u.hostname, u.port || (u.protocol === "https:" ? "443" : "80"));
  } catch {
    return null;
  }
}
