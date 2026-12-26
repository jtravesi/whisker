// Types and texts of the test user screens (designs: TargetUsers,
// TestUserForm, iteration 1f). Behaviour: docs/specs.md, F-008 (0.4).

import type { components } from "../../api/schema.gen.ts";
import type { IconName } from "../../components/icons.tsx";
import { errorCode, formatDate } from "../projects/format.ts";
import { formatBytes, formatDuration, hhmm } from "../scans/format.ts";

export type TestUser = components["schemas"]["TestUser"];
export type TestUserSummary = components["schemas"]["TestUserSummary"];
export type TestUserInput = components["schemas"]["TestUserInput"];
export type Method = components["schemas"]["SignInMethod"];
export type Settings = components["schemas"]["SignInSettings"];
export type SavedCredential = components["schemas"]["TestUserCredential"];
export type FieldError = components["schemas"]["TestUserFieldError"];
export type StepAction = components["schemas"]["SignInStep"]["action"];

export const MAX_TEST_USERS = 2;
export const MAX_STEPS = 20;
export const MAX_TOKENS = 10;
export const MAX_SCRIPT_BYTES = 1024 * 1024;
export const MAX_CERTIFICATE_BYTES = 100 * 1024;

interface MethodInfo {
  icon: IconName;
  title: string;
  /** What it is for, in its card. */
  text: string;
  /** What whisker does, in its section. */
  hint: string;
}

/** In the order of the form. */
export const METHODS: Record<Method, MethodInfo> = {
  login_page: {
    icon: "globe",
    title: "Login page",
    text: "A sign-in page with a user name and password. Also single-page apps and single sign-on. whisker finds the fields by itself.",
    hint: "A headless browser opens the page, fills the fields and signs in.",
  },
  login_request: {
    icon: "arrowRight",
    title: "Login request",
    text: "You know the request that signs in, for example a POST to /api/login that returns a token.",
    hint: "whisker sends this request, replacing the marks with the credentials.",
  },
  oauth2: {
    icon: "key",
    title: "OAuth 2.0",
    text: "An API that hands out tokens from a token URL, with a client ID and secret.",
    hint: "whisker asks the token URL for a token and sends it as Authorization: Bearer.",
  },
  http_auth: {
    icon: "lock",
    title: "HTTP authentication",
    text: "The browser shows its own sign-in box: Basic, Digest or NTLM.",
    hint: "whisker answers the browser’s own sign-in box.",
  },
  token: {
    icon: "copy",
    title: "Token or cookie",
    text: "A person has to sign in (CAPTCHA, SMS, push, passkey). Paste a token or session cookie you got by hand.",
    hint: "Sign in by hand in your browser, then copy the header or cookie here.",
  },
  recorded_script: {
    icon: "file",
    title: "Recorded script",
    text: "Nothing above works. Record the sign-in with ZAP’s browser extension and upload it.",
    hint: "Record the sign-in once in your browser with ZAP’s extension, then upload the file.",
  },
  client_certificate: {
    icon: "shield",
    title: "Client certificate",
    text: "The certificate alone signs you in. No user name or password.",
    hint: "Nothing else to fill in: the certificate below signs you in.",
  },
};

/**
 * Methods that sign in without a browser. The requests of a scan carry their
 * session, but an application that keeps it in the browser shows ZAP's one
 * what a visitor sees.
 */
export const signsInWithoutBrowser = (m: Method): boolean =>
  m === "login_request" || m === "oauth2" || m === "token";

export const STEP_LABELS: Record<StepAction, string> = {
  click: "Click",
  username: "Type user name",
  password: "Type password",
  code: "Type code",
  value: "Type another value",
  enter: "Press Enter",
  wait: "Wait",
};

const DAY = 86_400_000;

/** How long a certificate has left. Warned about from 30 days before. */
export function certificateState(expiresAt: string, now = Date.now()) {
  const left = Date.parse(expiresAt) - now;
  const days = Math.ceil(left / DAY);
  if (left <= 0) return { kind: "expired" as const, days: 0 };
  return { kind: days <= 30 ? ("soon" as const) : ("valid" as const), days };
}

export const daysText = (n: number) => `${n} ${n === 1 ? "day" : "days"}`;

/** When a token ends, if it is one that says so (JWT), as signin.expiry does. */
export function tokenExpiry(value: string): string | undefined {
  const claims = /[\w-]+\.([\w-]+)\.[\w-]*/.exec(value)?.[1];
  if (!claims) return undefined;
  try {
    const parsed: unknown = JSON.parse(atob(claims.replaceAll("-", "+").replaceAll("_", "/")));
    const exp =
      typeof parsed === "object" && parsed !== null && "exp" in parsed ? parsed.exp : undefined;
    if (typeof exp !== "number" || exp <= 0 || exp > 1e11) return undefined;
    return new Date(Math.floor(exp) * 1000).toISOString();
  } catch {
    return undefined;
  }
}

/** "expires today at 11:30, in 50 min", "expired on 3 Mar 2027 at 09:00". */
export function endText(expiresAt: string, now = Date.now()): string {
  const at = new Date(expiresAt);
  const day =
    at.toDateString() === new Date(now).toDateString() ? "today" : `on ${formatDate(expiresAt)}`;
  if (at.getTime() <= now) return `expired ${day} at ${hhmm(at)}`;
  return `expires ${day} at ${hhmm(at)}, in ${formatDuration(new Date(now).toISOString(), expiresAt)}`;
}

/** Whether it ends before a scan of that many seconds does. */
export const endsBefore = (at: string | undefined, seconds: number, now = Date.now()): boolean =>
  at !== undefined && Date.parse(at) < now + seconds * 1000;

/** What to say about when a pasted token ends (design: TestUserForm). */
export function expiryText(
  expiresAt: string | undefined,
  what: "token" | "cookie",
  now = Date.now(),
): { tone: "info" | "warning" | "error"; text: string } {
  if (!expiresAt) return { tone: "info", text: `whisker cannot read when this ${what} expires.` };
  const at = new Date(expiresAt);
  const left = at.getTime() - now;
  const day =
    at.toDateString() === new Date(now).toDateString() ? "today" : `on ${formatDate(expiresAt)}`;
  if (left <= 0)
    return {
      tone: "error",
      text: `The ${what} expired ${day} at ${hhmm(at)}. Sign in by hand, copy a new one and paste it here.`,
    };
  if (left < DAY)
    return {
      tone: "warning",
      text: `The ${what} expires ${day} at ${hhmm(at)}, in ${formatDuration(new Date(now).toISOString(), expiresAt)}. A long scan may lose the session.`,
    };
  return {
    tone: "info",
    text: `The ${what} expires ${day} at ${hhmm(at)}, read from the ${what} itself.`,
  };
}

// Contract error codes (docs/api/openapi.yaml).
const ERRORS: Record<string, string> = {
  archived: "This project is archived and read-only.",
  forbidden: "Your role in this project does not allow this change.",
  "not found": "This test user or its target no longer exists.",
  test_user_limit: "This target already has two test users. Delete one to add another.",
  test_user_in_use: "A scan is using this test user. Try again when it ends.",
  busy: "whisker is opening another certificate. Try again in a moment.",
};

export function testUserErrorText(body: unknown, fallback: string): string {
  return ERRORS[errorCode(body)] ?? fallback;
}

const URL_TEXT = "Enter a full URL that starts with http:// or https://.";
const OUTSIDE = "This URL is outside the target. Its host and path have to be allowed.";

/** What each credential is called inside a sentence. */
const NAMES: Partial<Record<FieldError["field"], string>> = {
  username: "user name",
  password: "password",
  client_id: "client ID",
  client_secret: "client secret",
  step_values: "value",
  token_values: "value",
  totp_seed: "seed",
  check_text: "text",
};

/** What is wrong with a field, next to it. */
export function fieldErrorText({ field, reason, index, detail }: FieldError): string {
  switch (field) {
    case "name":
      return "Use 1 to 64 characters.";
    case "method":
      return "Choose how this account signs in.";
    case "login_url":
    case "request_url":
    case "open_first":
    case "token_url":
    case "check_url":
      if (reason === "out_of_scope")
        return field === "check_url"
          ? "This page is not one that scans can reach. Use one inside the target’s scope."
          : OUTSIDE;
      return URL_TEXT;
    case "steps":
      if (reason === "code_missing") return "No step types the one-time code. Add “Type code”.";
      if (index === undefined)
        return reason === "out_of_range"
          ? `Use up to ${MAX_STEPS} steps.`
          : "No step types the password. Add “Type password”.";
      return reason === "out_of_range"
        ? "Wait from 1 to 60 seconds. A selector has up to 500 characters."
        : "Enter a CSS selector, or an XPath that starts with //.";
    case "request_body":
      if (reason === "code_missing")
        return "The body does not send the one-time code. Insert Code.";
      if (reason === "out_of_range") return "Use up to 10,000 characters.";
      return "Write a valid body with the mark {{password}}. The other marks are {{username}} and {{code}}.";
    case "token_location":
      return "Enter a JSON path such as $.access_token, or the name of a header.";
    case "token_header":
      return "Enter a header with the mark, such as Authorization: Bearer {{token}}.";
    case "scopes":
      return "Use up to 1,000 characters, separated by spaces.";
    case "domain":
      return "Enter a Windows domain, such as EXAMPLE.";
    case "tokens":
      if (reason === "duplicate") return "This header or cookie is already in the list.";
      if (index === undefined) return `Add 1 to ${MAX_TOKENS} headers or cookies.`;
      return "Enter the name of a header or cookie. Some headers, such as Host, cannot be set.";
    case "token_hosts":
    case "certificate_hosts":
      return "Choose at least one host of the target.";
    case "script":
      if (reason === "required") return "Choose the recorded script.";
      if (reason === "required_again") return "Upload the script again.";
      if (reason === "code_missing")
        return "The script does not type the one-time code. Put {{code}} where it goes.";
      if (reason === "out_of_range")
        return index === undefined
          ? `This file is too big: up to ${formatBytes(MAX_SCRIPT_BYTES)}.`
          : `Statement ${index + 1} is too long.`;
      if (reason === "out_of_scope")
        return index === undefined
          ? "The script opens a page outside the target. Record it again, or add the host as a sign-in host."
          : `Statement ${index + 1} opens a page outside the target. Add its host as a sign-in host.`;
      if (reason === "statement_not_allowed")
        return `Script refused. ${index === undefined ? "It has a statement" : `Statement ${index + 1}`}${detail ? `, ${detail},` : ""} does more than drive the browser. Scripts may only open pages, fill fields and click. Record the sign-in again without it.`;
      return "This is not a script recorded with ZAP’s browser extension.";
    case "totp":
      return reason === "totp_missing"
        ? "The sign-in asks for a one-time code, and there is no seed. Turn this on and enter it."
        : "These settings are not valid.";
    case "certificate":
      if (reason === "required") return "Choose the certificate.";
      if (reason === "required_again") return "Upload the certificate again.";
      if (reason === "no_private_key")
        return "This file has a certificate but no private key. Use a .p12 or .pfx, or a .pem that also holds the key.";
      if (reason === "key_encrypted")
        return "The key of this .pem has a password. Use a .p12 or .pfx instead.";
      if (reason === "out_of_range")
        return `This file is too big: up to ${formatBytes(MAX_CERTIFICATE_BYTES)}.`;
      return "This file could not be opened. Use a .p12 or .pfx, or a .pem with the certificate and its private key.";
    case "certificate_password":
      return "The password does not open this file.";
    default: {
      const name = NAMES[field] ?? "value";
      if (reason === "required") return `Enter the ${name}.`;
      if (reason === "required_again") return `Enter the ${name} again.`;
      if (reason === "out_of_range") return `This ${name} is too long.`;
      if (reason === "not_allowed") return `This sign-in has no use for a ${name}.`;
      if (field === "totp_seed")
        return "This is not a valid seed. Copy the text under the QR code, or the whole otpauth:// address.";
      return `This ${name} has characters that cannot be used.`;
    }
  }
}
