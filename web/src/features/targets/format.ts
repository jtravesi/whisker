// Types and texts shared by the target screens (designs: Targets,
// TargetForm, TargetDialogs, AdminAddresses, iteration 1e). Behaviour:
// docs/specs.md, F-002 (0.3).

import type { components } from "../../api/schema.gen.ts";
import type { IconName } from "../../components/icons.tsx";
import { errorCode } from "../projects/format.ts";
import type { Host, Scope, ScopeChange } from "./scope.ts";

export type Target = components["schemas"]["Target"];
export type TargetInput = components["schemas"]["TargetInput"];
export type HostState = components["schemas"]["TargetHostState"];
export type Authorisation = components["schemas"]["TargetAuthorisation"];
export type FieldError = components["schemas"]["TargetFieldError"];
export type PrivateAddress = components["schemas"]["PrivateAddress"];
export type Approval = NonNullable<HostState["approval"]>;

export const MAX_HOSTS = 20;
export const MAX_SIGN_IN_HOSTS = 10;
export const MAX_PATHS = 50;

interface Label {
  tone: "success" | "warning" | "danger";
  icon: IconName;
  text: string;
}

export const AUTHORISATION: Record<Target["authorisation_state"], Label> = {
  authorised: { tone: "success", icon: "shield", text: "Authorised" },
  not_recorded: { tone: "warning", icon: "alert", text: "Not recorded" },
  scope_changed: { tone: "warning", icon: "refresh", text: "Scope changed · record again" },
};

export const APPROVAL: Record<Approval, Label> = {
  approved: { tone: "success", icon: "check", text: "Private address · approved" },
  pending: { tone: "warning", icon: "clock", text: "Private address · waiting for an admin" },
  revoked: { tone: "danger", icon: "ban", text: "Private address · revoked" },
  refused: { tone: "danger", icon: "cross", text: "Private address · refused" },
};

const FURTHEST: Approval[] = ["refused", "revoked", "pending", "approved"];

/** The approval of a target's private hosts that is furthest from approved. */
export function targetApproval(hosts: HostState[]): Approval | undefined {
  return FURTHEST.find((a) => hosts.some((h) => h.approval === a));
}

/** Whether nothing about the hosts stops a scan from launching (SEC-02). */
export function hostsReady(hosts: HostState[]): boolean {
  return hosts.every(
    (h) => h.status !== "unchecked" && (h.approval === undefined || h.approval === "approved"),
  );
}

/** Whether a target is still as a scan of it found it. Only some use the sign-in hosts. */
export function sameTarget(
  now: Target,
  then: components["schemas"]["ScanTarget"],
  signsIn: boolean,
): boolean {
  const key = (t: Pick<Target, SharedField>, s: Scope) =>
    JSON.stringify([
      t.name,
      t.start_url,
      t.max_requests_per_second,
      t.accept_invalid_certificates,
      s.hosts.map(hostText).sort(),
      signsIn ? s.sign_in_hosts.map(hostText).sort() : [],
      [...s.allowed_paths].sort(),
      [...s.excluded_paths].sort(),
    ]);
  return key(now, scopeOf(now)) === key(then, then.scope);
}
type SharedField = "name" | "start_url" | "max_requests_per_second" | "accept_invalid_certificates";

/** What follows once an authorisation is recorded (design: Targets). */
export function recordedText(name: string, hosts: HostState[]): string {
  return `Authorisation recorded for ${name}.${hostsReady(hosts) ? " Scans can launch." : ""}`;
}

/** "shop.example.com:443", "[fd00::1]:443". */
export function hostText({ host, port }: Host): string {
  return host.includes(":") ? `[${host}]:${port}` : `${host}:${port}`;
}

/**
 * How the API writes the address of the computer where whisker runs, which
 * no other host can have.
 */
export const THIS_COMPUTER = "127.0.0.1";

/** The address of a host, for admins. */
export const addressText = (a: PrivateAddress) => (a.this_computer ? "This computer" : a.address);

/** The same, inside a sentence. This computer needs its port: each has its own approval. */
export const addressName = (a: PrivateAddress) =>
  a.this_computer ? `this computer (${hostText(a)})` : a.address;

/** An address written as such, not a name. */
export const isAddress = (host: string) => host.includes(":") || /^[\d.]+$/.test(host);

const count = (n: number, one: string) => `${n} ${n === 1 ? one : `${one}s`}`;

/** "2 hosts · 1 sign-in host · 1 excluded path" (design: Targets). */
export function scopeSummary(s: {
  hosts: unknown[];
  sign_in_hosts: unknown[];
  allowed_paths: string[];
  excluded_paths: string[];
}): string {
  return [
    count(s.hosts.length, "host"),
    ...(s.sign_in_hosts.length ? [count(s.sign_in_hosts.length, "sign-in host")] : []),
    ...(s.allowed_paths.length ? [count(s.allowed_paths.length, "allowed path")] : []),
    ...(s.excluded_paths.length ? [count(s.excluded_paths.length, "excluded path")] : []),
  ].join(" · ");
}

/** What a change did, and the host or path it is about. */
export function changeText(c: ScopeChange): { text: string; what: string } {
  switch (c.kind) {
    case "host_added":
      return { text: "Added host", what: c.host ? hostText(c.host) : "" };
    case "sign_in_host_added":
      return { text: "Added sign-in host", what: c.host ? hostText(c.host) : "" };
    case "allowed_path_added":
      return { text: "Added allowed path", what: c.path ?? "" };
    case "allowed_paths_removed":
      return { text: "Removed the last allowed path: every path may be tested", what: "" };
    case "excluded_path_removed":
      return { text: "Removed excluded path", what: c.path ?? "" };
  }
}

/** The changes in one sentence: "added host a:443, removed excluded path /b". */
export function changesText(changes: ScopeChange[]): string {
  return changes
    .map((c) => {
      const { text, what } = changeText(c);
      return `${text.charAt(0).toLowerCase()}${text.slice(1)}${what && ` ${what}`}`;
    })
    .join(", ");
}

export function scopeOf(
  t: Pick<Target, "hosts" | "sign_in_hosts" | "allowed_paths" | "excluded_paths">,
): Scope {
  const hosts = (list: HostState[]) => list.map(({ host, port }) => ({ host, port }));
  return {
    hosts: hosts(t.hosts),
    sign_in_hosts: hosts(t.sign_in_hosts),
    allowed_paths: t.allowed_paths,
    excluded_paths: t.excluded_paths,
  };
}

// Contract error codes (docs/api/openapi.yaml).
const ERRORS: Record<string, string> = {
  archived: "This project is archived and read-only.",
  forbidden: "Your role in this project does not allow this change.",
  "not found": "This target no longer exists.",
  target_limit: "This project already has 50 targets, the most it can have.",
  target_in_use: "A scan of this target is queued or running. Cancel it or wait until it ends.",
  nothing_to_request: "There is nothing to ask for again. Reload the page to see the target now.",
  resolver_unavailable:
    "whisker could not look up the hosts, so the target was not saved. Try again in a moment.",
  address_changed: "Someone else decided about this address. The list is up to date now.",
};

export function targetErrorText(body: unknown, fallback: string): string {
  return ERRORS[errorCode(body)] ?? fallback;
}

/** What is wrong with a field, next to it. value is what was written there. */
export function fieldErrorText({ field, reason }: FieldError, value: string): string {
  switch (field) {
    case "name":
      return "Use 1 to 64 characters.";
    case "start_url":
      return reason === "out_of_scope"
        ? "This URL is outside the target's own paths. Allow its path, or do not exclude it."
        : reason === "out_of_range"
          ? "This URL is too long."
          : "Enter a full URL that starts with http:// or https://.";
    case "hosts":
      switch (reason) {
        case "duplicate":
          return `${value} is already in the list.`;
        case "address_not_allowed":
          return isAddress(value.replace(/:\d+$/, ""))
            ? `${value} can never be scanned.`
            : `${value} has an address that can never be scanned.`;
        case "whisker_itself":
          return `${value} is whisker itself, which can never be scanned.`;
        case "out_of_range":
          return `A target has 1 to ${MAX_HOSTS} hosts.`;
        default:
          return "Enter an exact host name or address, and a port from 1 to 65535.";
      }
    case "sign_in_hosts":
      switch (reason) {
        case "duplicate":
          return `${value} is already a host of this target.`;
        case "address_not_allowed":
          return isAddress(value.replace(/:\d+$/, ""))
            ? `${value} can never be used.`
            : `${value} has an address that can never be used.`;
        case "whisker_itself":
          return `${value} is whisker itself, which can never be used.`;
        case "out_of_range":
          return `A target has up to ${MAX_SIGN_IN_HOSTS} sign-in hosts.`;
        default:
          return "Enter an exact host name or address, and a port from 1 to 65535.";
      }
    case "allowed_paths":
    case "excluded_paths":
      if (reason === "duplicate") return `${value} is already in the list.`;
      if (reason === "out_of_range") return `Use up to ${MAX_PATHS} paths.`;
      return "Enter a path that starts with /, without a query string, .. or encoded slashes.";
    case "max_requests_per_second":
      return "Enter a number from 1 to 50.";
    case "reference":
      return "Use up to 200 characters.";
  }
}
