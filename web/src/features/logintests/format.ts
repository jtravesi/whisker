// Types and texts of the login test (design: LoginTest, iteration 1f).
// Behaviour: docs/specs.md, F-008 (0.4). Texts of the target are data: they
// are only shown as text (SEC-16).

import type { components } from "../../api/schema.gen.ts";
import { errorCode } from "../projects/format.ts";
import { blockedReasonText, formatSeconds } from "../scans/format.ts";
import { hostsReady, hostText, type Target } from "../targets/format.ts";
import type { Host } from "../targets/scope.ts";
import type { Method } from "../testusers/format.ts";

export type LoginTest = components["schemas"]["LoginTest"];
export type LoginTestStatus = components["schemas"]["LoginTestStatus"];
export type Step = components["schemas"]["LoginTestStep"];
export type Reason = components["schemas"]["LoginTestReason"];
export type Proof = components["schemas"]["LoginTestProof"];

export const isActive = (s: LoginTestStatus) => s === "queued" || s === "running";

export const STEP_LABELS: Record<Step["step"], string> = {
  open_page: "Open the page",
  username: "Type the user name",
  password: "Type the password",
  code: "Type the code",
  send_request: "Send the request",
  steps: "Follow the steps",
  script: "Run the recorded script",
  check_session: "Check the session",
};

export const STATE_LABELS: Record<Step["state"], string> = {
  pending: "Not started",
  running: "Running",
  done: "Done",
  skipped: "Done",
  not_confirmed: "Not confirmed",
  failed: "Failed",
};

/** "0.4 s", "72.5 s". */
export const secondsText = (ms: number) => `${(ms / 1000).toFixed(1)} s`;

/** How long the whole test took: "18 s", "1 min 5 s". */
export const tookText = (from: string, to: string) =>
  formatSeconds(Math.max(0, Math.round((Date.parse(to) - Date.parse(from)) / 1000)));

/** "0:42", "3:00". */
export function clockText(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

/** What a button of the panel opens the form of the test user for. */
export type Fix =
  "settings" | "steps" | "credentials" | "code" | "certificate" | "check" | "token" | "script";
const FIXES: readonly unknown[] = [
  "settings",
  "steps",
  "credentials",
  "code",
  "certificate",
  "check",
  "token",
  "script",
] satisfies Fix[];

/** What the page was opened for, from the state of the location. */
export function fixOf(state: unknown): Fix | undefined {
  const fix = typeof state === "object" && state !== null && "fix" in state ? state.fix : undefined;
  return FIXES.includes(fix) ? (fix as Fix) : undefined;
}

export interface Explanation {
  title: string;
  /** What happened. */
  text: string;
  todo: string;
  /** The change in the test user that may solve it, and its button. */
  fix?: { label: string; to: Fix };
  /** The host that would have to be a sign-in host. */
  addHost?: Host;
  /** A change of settings solves it, so an Analyst has to ask a Manager. */
  managers: boolean;
}

/** A text of the page inside a sentence, which has its own full stop. */
const quoted = (text: string) => `“${text.replace(/[.\s]+$/, "")}”`;

const said = (detail: string | undefined, otherwise: string) =>
  detail ? `The page answered ${quoted(detail)}.` : otherwise;

/** What a login test, or a scan that could not sign in, says about why. */
export type Outcome = Pick<
  LoginTest,
  "reason" | "detail" | "url" | "connection_problem" | "position" | "host" | "time_limit_seconds"
> & { steps: Pick<Step, "step" | "state">[] };

/** Why a request did not reach the target. */
function connectionText(t: Outcome): { text: string; todo: string } {
  const where = t.url ?? "The page";
  const check = "Check that the target is up and that the URL is right.";
  switch (t.connection_problem) {
    case undefined:
      return {
        text:
          t.detail && /^\d{3}$/.test(t.detail)
            ? `${where} answered with the error ${t.detail}.`
            : `${where} could not be opened.`,
        todo: check,
      };
    case "unresolved":
      return { text: `The name in ${where} did not resolve to any address.`, todo: check };
    case "unreachable":
      return { text: `${where} did not accept the connection.`, todo: check };
    case "no_response":
      return { text: `${where} did not answer in time.`, todo: check };
    case "invalid_certificate":
      return {
        text: `The certificate of ${where} is not valid.`,
        todo: "Fix the certificate, or accept invalid certificates in the target.",
      };
    case "path_not_allowed":
    case "path_ambiguous":
      return {
        text: `${where} is not in the scope. The request was blocked.`,
        todo: "Check the allowed and excluded paths of the target.",
      };
    case "client_certificate_refused":
      return {
        text: `${where} asks for a client certificate, or refused the one it got.`,
        todo: "Check the client certificate and the hosts that receive it.",
      };
    case "sign_in_limit":
      return {
        text: "Signing in needs too many requests to the sign-in hosts.",
        todo: "Wait 5 minutes and test again.",
      };
    case "gateway_not_ready":
      return { text: "whisker could not look up the host.", todo: "Test again in a minute." };
    default:
      return { text: `${where}: ${blockedReasonText(t.connection_problem, false)}.`, todo: check };
  }
}

/** Advice for the check. Without a browser, the pages of many apps are always the same. */
const signedInCheck = (method: Method) =>
  method === "login_page" || method === "recorded_script"
    ? "Set a page and a text that only shows when signed in, such as “Sign out”."
    : "Set a page and a text that only shows when signed in. In a single-page app, use an address of its API that says who is signed in, and the user name as the text.";

/** What to say about a test that failed or was not confirmed, and how to fix it. */
export function explain(t: Outcome, method: Method): Explanation {
  // Without one of its hosts, what the page said may be wrong.
  if (t.connection_problem === "address_not_allowed" && t.reason !== "page_not_reached")
    return {
      title: "Address that can never be scanned",
      text: "A host of the target has an address that whisker never connects to. Its requests were blocked, so signing in may have failed only because of that.",
      todo: "Check the address that each host of the target resolves to, then test again.",
      managers: false,
    };
  switch (t.reason) {
    case "page_not_reached":
      return { title: "Page not reached", ...connectionText(t), managers: true };
    case "field_not_found":
      return { title: "Field not found", managers: true, ...missingField(t, method) };
    case "credentials_refused":
      return {
        title: "Credentials refused",
        text: said(t.detail, "The application did not accept them."),
        todo:
          method === "token"
            ? "Sign in by hand and paste a new token or cookie."
            : method === "client_certificate"
              ? "Check that the certificate is the one the application expects and that it is sent to this host."
              : method === "oauth2"
                ? "Check the client ID and secret, and the user name and password if it has them."
                : "Check the user name and password, then replace them.",
        fix:
          method === "client_certificate"
            ? { label: "Replace certificate", to: "certificate" }
            : { label: "Replace credentials", to: "credentials" },
        managers: true,
      };
    case "code_refused":
      return {
        title: "Code refused",
        text: t.detail
          ? `The one-time code was not accepted. ${said(t.detail, "")}`
          : "The one-time code was not accepted.",
        todo: "Check the seed, and that the whisker server’s clock is right.",
        fix: { label: "Edit one-time code", to: "code" },
        managers: true,
      };
    case "certificate_refused":
      return {
        title: "Certificate refused",
        ...(method === "client_certificate"
          ? {
              text: `The server rejected the client certificate${t.detail ? ` (${t.detail})` : ""}.`,
              todo: "Check that the certificate is the one the application expects and that it is sent to this host.",
              fix: { label: "Replace certificate", to: "certificate" },
            }
          : {
              // Only the form knows whether this test user has one.
              text: `The server asks for a client certificate, or rejected the one it got${t.detail ? ` (${t.detail})` : ""}.`,
              todo: "Add the certificate that the application expects. If there is one, check that it is the right one and that it is sent to this host.",
              fix: { label: "Edit certificate", to: "certificate" },
            }),
        managers: true,
      };
    case "person_needed":
      return {
        title: "A step needs a person",
        text: `${
          t.detail === "CAPTCHA"
            ? "The page asks to solve a CAPTCHA."
            : t.detail
              ? `The page says ${quoted(t.detail)}.`
              : "The page asks for something that only a person can do."
        } whisker cannot solve CAPTCHAs, SMS or email codes, push approval or passkeys.`,
        todo: "If it asks for the code of an authenticator app, add its seed. Otherwise, sign in by hand and use Token or cookie instead.",
        ...(method !== "token" && { fix: { label: "Switch to Token or cookie", to: "token" } }),
        managers: true,
      };
    case "host_out_of_scope": {
      const host = t.host && hostText(t.host);
      return {
        title: "Host out of the scope",
        text: `Signing in went to ${host ?? "a host"}, which is not a host of this target. The request was blocked.`,
        todo: host
          ? `Add ${host} as a sign-in host. This ends the authorisation until it is recorded again.`
          : "Add it to the target as a sign-in host.",
        ...(t.host && { addHost: t.host }),
        managers: true,
      };
    }
    case "no_session":
      return {
        title: "No session found",
        text: `Signing in finished, but it left no cookie or token that the application accepts.${t.detail ? ` ${said(t.detail, "")}` : ""}`,
        todo:
          method === "login_page" || method === "recorded_script"
            ? "Check the signed-in check, or use Login request if the app returns a token."
            : method === "oauth2"
              ? "Check the scopes, and that the application accepts the tokens of this client."
              : "Check where the answer has the token, and the header that sends it.",
        fix:
          method === "login_page" || method === "recorded_script"
            ? { label: "Edit signed-in check", to: "check" }
            : { label: "Edit sign-in", to: "settings" },
        managers: true,
      };
    case "timeout":
      return {
        title: "Timeout",
        text: `Signing in did not end before the ${Math.round(t.time_limit_seconds / 60)} minute limit.`,
        todo: "Remove Wait steps that are too long, or check that the target is not slow.",
        managers: true,
      };
    case "nothing_changes":
      return {
        title:
          "The sign-in finished without errors, but nothing tells whether the account is signed in.",
        text: "The pages look the same before and after. Gray box scans need a check to know when the session is lost.",
        todo: signedInCheck(method),
        fix: { label: "Set how to know it is signed in", to: "check" },
        managers: true,
      };
    case "check_always_same":
      return {
        title: "The signed-in check says the same with and without the session.",
        text: "Its text is always there, or never, so it cannot tell whether the account is signed in.",
        todo: signedInCheck(method),
        fix: { label: "Edit signed-in check", to: "check" },
        managers: true,
      };
    case "address_not_approved":
      return {
        title: "Private address not approved",
        text: "A host of the target has a new private address. The request was blocked, and the admins of whisker were asked for it.",
        todo: "Test again once an admin approves it in Users › Private addresses.",
        managers: false,
      };
    case "certificate_expired":
      return {
        title: "Certificate expired",
        text: "The client certificate has expired.",
        todo: "Replace the certificate.",
        fix: { label: "Replace certificate", to: "certificate" },
        managers: true,
      };
    case "credentials_unreadable":
      return {
        title: "Credentials cannot be read",
        text: "The key of whisker changed since they were typed.",
        todo: "Type them again.",
        fix: { label: "Replace credentials", to: "credentials" },
        managers: true,
      };
    default: // tool_error
      return {
        title: "whisker could not finish the test",
        text: "This says nothing about the sign-in.",
        todo: "Test again. If it fails again, an admin can look at the log of the worker.",
        managers: false,
      };
  }
}

function missingField(t: Outcome, method: Method): Pick<Explanation, "text" | "todo" | "fix"> {
  const answered = t.detail ? ` ${said(t.detail, "")}` : "";
  const n = (t.position ?? 0) + 1;
  if (method === "recorded_script")
    return {
      text: `Statement ${n} of the script did not find its element on the page.`,
      todo: "The application may have changed. Record the sign-in again.",
      fix: { label: "Replace script", to: "script" },
    };
  if (t.position !== undefined)
    return {
      text:
        t.detail === "invalid selector"
          ? `The selector of step ${n} is not valid.`
          : `Step ${n} did not find its element on the page.`,
      todo: `Check the selector of step ${n}.`,
      fix: { label: "Edit steps", to: "steps" },
    };
  const at = t.steps.find((s) => s.state === "failed")?.step;
  if (method !== "login_page")
    return {
      text: `The page did not have what the request needs.${answered}`,
      todo: "Check the page to open first and the body of the request.",
      fix: { label: "Edit sign-in", to: "settings" },
    };
  const texts: Partial<Record<Step["step"], string>> = {
    password:
      "No password field on the page. The form may ask for the email first and show the password on a second page.",
    code: "No field for the one-time code on the page.",
  };
  // Nothing has been sent yet, so what the page says is not an answer.
  if (at === "username")
    return {
      text: "No field for the user name on the page.",
      todo: "Check that the login page URL opens the form. If it does, add steps: type the user name, click Next, then type the password.",
      fix: { label: "Edit sign-in", to: "settings" },
    };
  return {
    text: `${(at && texts[at]) ?? "No field for the user name on the page."}${answered}`,
    todo: "Add steps: type the user name, click Next, then type the password.",
    fix: { label: "Add steps", to: "steps" },
  };
}

/** The path of a URL, for a sentence. */
export function pathOf(url: string): string {
  try {
    return new URL(url).pathname;
  } catch {
    return url;
  }
}

/** What the page did for a visitor who had not signed in. */
export function beforeText({ sign_in_form, with: signedIn, without }: Proof): string {
  if (without.status === 0) return "Before, the server refused the connection.";
  if (without.location) return `Before, it redirected to ${pathOf(without.location)}.`;
  if (sign_in_form) return "Before, it asked to sign in.";
  if (without.status !== signedIn.status) return `Before, it answered ${without.status}.`;
  return "";
}

/**
 * Why a login test cannot start, or nothing. It needs the same as a scan, for
 * the sign-in hosts too.
 */
export function whyNotReady(target: Target): string {
  if (target.authorisation_state !== "authorised")
    return "Test login needs the authorisation of the target to be recorded.";
  if (hostsReady([...target.hosts, ...target.sign_in_hosts])) return "";
  return [...target.hosts, ...target.sign_in_hosts].some((h) => h.status === "unchecked")
    ? "Test login needs the hosts of the target to be checked. Edit it and save it again."
    : "Test login needs an admin to approve the private addresses of the target.";
}

// Contract error codes (docs/api/openapi.yaml).
const ERRORS: Record<string, string> = {
  archived: "This project is archived and read-only.",
  target_not_authorised: "Testing the current scope of this target is not authorised.",
  target_not_checked:
    "The hosts of this target have not been checked. A Manager must edit it and save it again.",
  address_not_approved: "A host of this target has a private address that is not approved.",
  test_user_outdated:
    "The target has changed since the credentials were typed. A Manager must type them again.",
  credentials_unreadable:
    "The credentials cannot be read, because the key of whisker changed. A Manager must type them again.",
  test_user_in_use: "A scan is using this test user. Test its login when the scan ends.",
  certificate_expired: "The client certificate has expired. A Manager must replace it.",
  "not found": "This test user does not exist any more.",
};

export function loginTestErrorText(body: unknown, fallback: string): string {
  return ERRORS[errorCode(body)] ?? fallback;
}
