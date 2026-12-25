// What the test user form has, and how it becomes what the API takes
// (F-008). No JSX here, so that it can be tested on its own.

import type { Fix } from "../logintests/format.ts";
import { hostText, type Target } from "../targets/format.ts";
import { startHost, tidyNumber, type Host } from "../targets/scope.ts";
import {
  fieldErrorText,
  type FieldError,
  type Method,
  type SavedCredential,
  type Settings,
  type StepAction,
  type TestUser,
  type TestUserInput,
} from "./format.ts";
import { isAddress, type Algorithm } from "./totp.ts";

export interface StepRow {
  id: number;
  action: StepAction;
  selector: string;
  seconds: string;
  /** What "Type another value" types. */
  value: string;
}

export interface TokenRow {
  id: number;
  kind: "header" | "cookie";
  name: string;
  value: string;
}

export interface PickedFile {
  name: string;
  size: number;
  /** The text of a script, or a certificate in Base64. */
  content: string;
}

/** Everything written in the form. Methods that are not chosen keep theirs. */
export interface Draft {
  name: string;
  method: Method;
  username: string;
  password: string;
  loginUrl: string;
  steps: StepRow[];
  httpMethod: "POST" | "PUT";
  requestUrl: string;
  openFirst: string;
  format: "form" | "json";
  body: string;
  answerIsToken: boolean;
  tokenLocation: string;
  tokenHeader: string;
  tokenUrl: string;
  grant: "client_credentials" | "password";
  clientId: string;
  clientSecret: string;
  scopes: string;
  clientAuth: "body" | "basic";
  scheme: "basic" | "digest" | "ntlm";
  domain: string;
  tokens: TokenRow[];
  /** Hosts as hostText writes them. */
  tokenHosts: string[];
  script: PickedFile | null;
  totp: boolean;
  seed: string;
  algorithm: Algorithm;
  digits: number;
  period: number;
  usesCertificate: boolean;
  certificate: PickedFile | null;
  certificatePassword: string;
  certificateHosts: string[];
  check: "automatic" | "signed_in" | "signed_out";
  checkUrl: string;
  checkText: string;
}

export const BODIES: Record<Draft["format"], string> = {
  form: "username={{username}}&password={{password}}",
  json: '{\n  "username": "{{username}}",\n  "password": "{{password}}"\n}',
};

export const nextId = (rows: { id: number }[]) => Math.max(-1, ...rows.map((r) => r.id)) + 1;

export const newStep = (rows: StepRow[], action: StepAction): StepRow => ({
  id: nextId(rows),
  action,
  selector: "",
  seconds: "2",
  value: "",
});

/** What "Add steps" adds. */
export const FIRST_STEPS: StepAction[] = ["username", "password", "click"];

const targetStart = (target: Target) => startHost(target.start_url);

export function draftOf(saved: TestUser | null, target: Target): Draft {
  const x: Settings = saved?.settings ?? {};
  const start = targetStart(target);
  const first = start ? [hostText(start)] : [];
  const hosts = (list: Host[] | undefined) => list?.map(hostText) ?? first;
  return {
    name: saved?.name ?? "",
    method: saved?.method ?? "login_page",
    username: x.username ?? "",
    password: "",
    loginUrl: x.login_page?.url ?? "",
    steps: (x.login_page?.steps ?? []).map((step, id) => ({
      id,
      action: step.action,
      selector: step.selector ?? "",
      seconds: String(step.seconds ?? 2),
      value: "",
    })),
    httpMethod: x.login_request?.http_method ?? "POST",
    requestUrl: x.login_request?.url ?? "",
    openFirst: x.login_request?.open_first ?? "",
    format: x.login_request?.format ?? "json",
    body: x.login_request?.body ?? BODIES.json,
    answerIsToken: x.login_request?.token !== undefined,
    tokenLocation: x.login_request?.token?.location ?? "$.access_token",
    tokenHeader: x.login_request?.token?.header ?? "Authorization: Bearer {{token}}",
    tokenUrl: x.oauth2?.token_url ?? "",
    grant: x.oauth2?.grant ?? "client_credentials",
    clientId: x.oauth2?.client_id ?? "",
    clientSecret: "",
    scopes: x.oauth2?.scopes ?? "",
    clientAuth: x.oauth2?.client_auth ?? "body",
    scheme: x.http_auth?.scheme ?? "basic",
    domain: x.http_auth?.domain ?? "",
    tokens: (x.token?.items ?? [{ kind: "header", name: "Authorization" } as const]).map(
      ({ kind, name }, id) => ({ id, kind, name, value: "" }),
    ),
    tokenHosts: hosts(x.token?.hosts),
    script: null,
    totp: x.totp !== undefined,
    seed: "",
    algorithm: x.totp?.algorithm ?? "SHA1",
    digits: x.totp?.digits ?? 6,
    period: x.totp?.period ?? 30,
    usesCertificate: x.certificate !== undefined,
    certificate: null,
    certificatePassword: "",
    certificateHosts: hosts(x.certificate?.hosts),
    check: x.check?.shown ?? "automatic",
    checkUrl: x.check?.url ?? "",
    checkText: x.check?.text ?? "",
  };
}

/** The section of the form where a failed login test is fixed. */
export const FIX_SECTIONS: Record<Fix, string> = {
  settings: "sign-in",
  steps: "sign-in",
  credentials: "sign-in",
  script: "sign-in",
  token: "sign-in",
  code: "one-time-code",
  certificate: "client-certificate",
  check: "signed-in-check",
};

/** The draft with what the fix needs already open. */
export function draftToFix(d: Draft, fix: Fix | undefined): Draft {
  switch (fix) {
    case "steps":
      if (d.steps.length > 0) return d;
      return {
        ...d,
        steps: FIRST_STEPS.reduce<StepRow[]>((all, a) => [...all, newStep(all, a)], []),
      };
    case "token":
      return { ...d, method: "token" };
    case "check":
      return d.check === "automatic" ? { ...d, check: "signed_in" } : d;
    case "certificate":
      return d.method === "client_certificate" ? d : { ...d, usesCertificate: true };
    default:
      return d;
  }
}

/** The saved credentials that the fix is about, by credentialKey. */
export function credentialsToFix(saved: TestUser | null, fix: Fix | undefined): string[] {
  const kinds: Partial<Record<Fix, SavedCredential["kind"][]>> = {
    credentials: ["password", "client_secret", "header", "cookie"],
    code: ["totp_seed"],
    certificate: ["certificate"],
    script: ["script"],
  };
  const wanted = (fix && kinds[fix]) ?? [];
  return (saved?.credentials ?? []).filter((c) => wanted.includes(c.kind)).map(credentialKey);
}

/** The methods that have somewhere to type a one-time code. */
export const takesCode = (m: Method) =>
  m === "login_page" || m === "login_request" || m === "recorded_script";

export const hasCertificate = (d: Draft) => d.usesCertificate || d.method === "client_certificate";

const MARKS = ["username", "password", "code"] as const;
type Mark = (typeof MARKS)[number];

const marksIn = (text: string): Mark[] => MARKS.filter((m) => text.includes(`{{${m}}}`));

const isObject = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null;

/** The marks that a script uses, in the same places as parseScript in script.go. */
function marksOfScript(content: string): Mark[] {
  let script: unknown;
  try {
    script = JSON.parse(content);
  } catch {
    return [];
  }
  if (!isObject(script)) return [];
  const { statements, parameters } = script;
  const texts: unknown[] = [];
  for (const x of Array.isArray(statements) ? (statements as unknown[]) : []) {
    if (isObject(x) && x.enabled !== false) texts.push(x.value, x.element, x.url);
  }
  const tokens = isObject(parameters) && isObject(parameters.tokens) ? parameters.tokens : {};
  for (const [name, value] of Object.entries(tokens)) {
    if (!MARKS.some((m) => m === name)) texts.push(value);
  }
  return marksIn(texts.filter((x) => typeof x === "string").join("\n"));
}

/** The credentials that a recorded script asks for, besides those it has. */
export function scriptMarks(d: Draft, saved: TestUser | null): Mark[] {
  if (d.script) return marksOfScript(d.script.content);
  return saved?.settings.recorded_script?.marks ?? [];
}

/** Whether the method of the draft has a user name and a password. */
export function signsInWith(
  d: Draft,
  saved: TestUser | null,
): { username: boolean; password: boolean } {
  switch (d.method) {
    case "login_page":
    case "http_auth":
      return { username: true, password: true };
    case "login_request":
      return { username: marksIn(d.body).includes("username"), password: true };
    case "oauth2":
      return { username: d.grant === "password", password: d.grant === "password" };
    case "recorded_script": {
      const marks = scriptMarks(d, saved);
      return { username: marks.includes("username"), password: marks.includes("password") };
    }
    default:
      return { username: false, password: false };
  }
}

const picked = (texts: string[], hosts: Host[]): Host[] =>
  hosts.filter((h) => texts.includes(hostText(h))).map(({ host, port }) => ({ host, port }));

export const certificateChoices = (t: Target) => [...t.hosts, ...t.sign_in_hosts];

/** What the API takes. It has only what the method uses. */
export function toInput(d: Draft, target: Target, saved: TestUser | null): TestUserInput {
  const settings: Settings = {};
  const credentials: NonNullable<TestUserInput["credentials"]> = {};
  const uses = signsInWith(d, saved);
  if (uses.username) settings.username = d.username.trim();
  if (uses.password && d.password) credentials.password = d.password;

  switch (d.method) {
    case "login_page": {
      settings.login_page = { url: d.loginUrl.trim() };
      if (d.steps.length > 0) {
        settings.login_page.steps = d.steps.map(({ action, selector, seconds }) =>
          action === "enter"
            ? { action }
            : action === "wait"
              ? { action, seconds: tidyNumber(seconds) }
              : { action, selector: selector.trim() },
        );
      }
      const values = d.steps.filter((x) => x.action === "value").map((x) => x.value);
      if (values.some(Boolean)) credentials.step_values = values;
      break;
    }
    case "login_request":
      settings.login_request = {
        http_method: d.httpMethod,
        url: d.requestUrl.trim(),
        format: d.format,
        body: d.body,
        ...(d.openFirst.trim() ? { open_first: d.openFirst.trim() } : {}),
        ...(d.answerIsToken
          ? { token: { location: d.tokenLocation.trim(), header: d.tokenHeader.trim() } }
          : {}),
      };
      break;
    case "oauth2":
      settings.oauth2 = {
        token_url: d.tokenUrl.trim(),
        grant: d.grant,
        client_id: d.clientId.trim(),
        client_auth: d.clientAuth,
        ...(d.scopes.trim() ? { scopes: d.scopes.trim() } : {}),
      };
      if (d.clientSecret) credentials.client_secret = d.clientSecret;
      break;
    case "http_auth":
      settings.http_auth = {
        scheme: d.scheme,
        ...(d.scheme === "ntlm" && d.domain.trim() ? { domain: d.domain.trim() } : {}),
      };
      break;
    case "token":
      settings.token = {
        items: d.tokens.map(({ kind, name }) => ({ kind, name: name.trim() })),
        hosts: picked(d.tokenHosts, target.hosts),
      };
      if (d.tokens.some((t) => t.value)) credentials.token_values = d.tokens.map((t) => t.value);
      break;
    case "recorded_script":
      settings.recorded_script = d.script ? { file_name: d.script.name } : {};
      if (d.script) credentials.script = d.script.content;
      break;
    case "client_certificate":
      break;
  }

  if (d.totp && takesCode(d.method)) {
    settings.totp = { algorithm: d.algorithm, digits: d.digits, period: d.period };
    if (d.seed.trim()) credentials.totp_seed = d.seed.trim();
  }
  if (hasCertificate(d)) {
    settings.certificate = { hosts: picked(d.certificateHosts, certificateChoices(target)) };
    if (d.certificate) {
      credentials.certificate = {
        file: d.certificate.content,
        ...(d.certificatePassword ? { password: d.certificatePassword } : {}),
      };
    }
  }
  if (d.check !== "automatic") {
    settings.check = { url: d.checkUrl.trim(), text: d.checkText, shown: d.check };
  }
  return {
    name: d.name.trim(),
    method: d.method,
    settings,
    ...(Object.keys(credentials).length > 0 ? { credentials } : {}),
  };
}

/** How a saved credential is known: "password", "header:authorization", "cookie:session". */
export const credentialKey = (c: Pick<SavedCredential, "kind" | "name">) =>
  c.name === undefined ? c.kind : `${c.kind}:${c.name}`;

export const tokenKey = (t: Pick<TokenRow, "kind" | "name">) =>
  `${t.kind}:${t.kind === "header" ? t.name.trim().toLowerCase() : t.name.trim()}`;

/** Whether something is typed for a credential, which would replace the saved one. */
export function isTyped(d: Draft, key: string): boolean {
  switch (key) {
    case "password":
      return d.password !== "";
    case "client_secret":
      return d.clientSecret !== "";
    case "totp_seed":
      return d.seed !== "";
    case "step_values":
      return d.steps.some((x) => x.action === "value" && x.value !== "");
    default:
      return d.tokens.some((x) => tokenKey(x) === key && x.value !== "");
  }
}

/** Why saved credentials have to be typed again: a part of a sentence. */
export interface Again {
  /** "You changed the login page URL." */
  why: string;
  /** Whether they would go somewhere else, or be used in another way. */
  address: boolean;
}

/**
 * Whether the saved credentials would go somewhere else than where they were
 * typed for (SEC-44). The API decides: this follows signin.Normalise in
 * backend/internal/signin/validate.go, to ask for them before saving.
 */
export function askedAgain(d: Draft, target: Target, saved: TestUser): Again | null {
  const you = (what: string, address = true): Again => ({ why: `You changed ${what}.`, address });
  if (saved.method !== d.method) return you("the sign-in method", false);
  const old = saved.settings;
  const now = toInput(d, target, saved).settings;
  switch (d.method) {
    case "login_page":
      if (old.login_page?.url !== now.login_page?.url) return you("the login page URL");
      if (!same(old.login_page?.steps ?? [], now.login_page?.steps ?? []))
        return you("the steps", false);
      return null;
    case "login_request": {
      const of = (r: Settings["login_request"]) => [
        r?.http_method,
        r?.url,
        r?.open_first,
        r?.format,
        r?.body,
        r?.token?.location,
        r?.token?.header,
      ];
      if (old.login_request?.url !== now.login_request?.url) return you("the request URL");
      return same(of(old.login_request), of(now.login_request))
        ? null
        : you("the login request", false);
    }
    case "oauth2":
      if (old.oauth2?.token_url !== now.oauth2?.token_url) return you("the token URL");
      if (old.oauth2?.grant !== now.oauth2?.grant) return you("the grant", false);
      if (old.oauth2?.client_auth !== now.oauth2?.client_auth)
        return you("how the client identifies itself", false);
      return null;
    case "http_auth": {
      if (old.http_auth?.scheme !== now.http_auth?.scheme) return you("the scheme", false);
      const start = targetStart(target);
      const was = old.http_auth?.host;
      return start && was && hostText(start) !== hostText(was)
        ? { why: "The target’s start URL has another host now.", address: true }
        : null;
    }
    case "token":
      return wider(old.token?.hosts, now.token?.hosts)
        ? you("the hosts that receive the credentials")
        : null;
    case "recorded_script":
      return d.script ? you("the recorded script", false) : null;
    default:
      return null;
  }
}

/** Which of the saved credentials those are, by their names. */
export function neededAgain(d: Draft, saved: TestUser): string[] {
  if (saved.method !== d.method) {
    return d.method === "client_certificate" ? [] : ["the credentials"];
  }
  const had = (kind: SavedCredential["kind"]) => saved.credentials.some((c) => c.kind === kind);
  const uses = signsInWith(d, saved);
  return [
    ...(uses.password && had("password") ? ["the password"] : []),
    ...(had("client_secret") ? ["the client secret"] : []),
    ...(had("step_values") && d.steps.some((x) => x.action === "value")
      ? ["the values of the steps"]
      : []),
    ...(had("header") || had("cookie") ? ["the values"] : []),
    ...(d.totp && had("totp_seed") ? ["the one-time code seed"] : []),
  ];
}

/** The same for the certificate, which has its own hosts. */
export function certificateAskedAgain(d: Draft, target: Target, saved: TestUser): Again | null {
  if (saved.method !== d.method) return { why: "You changed the sign-in method.", address: false };
  const now = toInput(d, target, saved).settings.certificate?.hosts;
  return wider(saved.settings.certificate?.hosts, now)
    ? { why: "You changed the hosts that receive the certificate.", address: true }
    : null;
}

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

const wider = (old: Host[] = [], now: Host[] = []) => {
  const known = old.map(hostText);
  return now.some((h) => !known.includes(hostText(h)));
};

/** Which hosts receive the credentials, the certificate too, for the summary. */
export function sendsTo(d: Draft, target: Target): string[] {
  const certificate = hasCertificate(d)
    ? picked(d.certificateHosts, certificateChoices(target)).map(hostText)
    : [];
  return [...new Set([...methodSendsTo(d, target), ...certificate])];
}

function methodSendsTo(d: Draft, target: Target): string[] {
  const of = (url: string) => {
    const host = startHost(url);
    return host ? [hostText(host)] : [];
  };
  switch (d.method) {
    case "login_page":
      return of(d.loginUrl);
    case "login_request":
      return of(d.requestUrl);
    case "oauth2":
      return of(d.tokenUrl);
    case "http_auth":
      return of(target.start_url);
    case "token":
      return picked(d.tokenHosts, target.hosts).map(hostText);
    case "client_certificate":
    case "recorded_script":
      return [];
  }
}

/** The host of a URL when it is none of the target's, which whisker blocks. */
export function outsideHost(url: string, target: Target): Host | null {
  const host = startHost(url);
  if (!host) return null;
  const known = certificateChoices(target).map(hostText);
  return known.includes(hostText(host)) ? null : host;
}

/** What is wrong, by field or by "field:row". */
export type Errors = Record<string, string>;

export function placeErrors(fields: FieldError[], d: Draft): Errors {
  const rows: Partial<Record<FieldError["field"], { id: number }[]>> = {
    steps: d.steps,
    step_values: d.steps.filter((x) => x.action === "value"),
    tokens: d.tokens,
    token_values: d.tokens,
  };
  const out: Errors = {};
  for (const f of fields) {
    const row = f.index === undefined ? undefined : rows[f.field]?.[f.index];
    out[row ? `${f.field}:${row.id}` : f.field] ??= fieldErrorText(f);
  }
  return out;
}

/** What was typed that cannot be read again, by its name. */
export function typedSecrets(d: Draft): string[] {
  return [
    ...(d.password ? ["the password"] : []),
    ...(d.clientSecret ? ["the client secret"] : []),
    ...(d.steps.some((x) => x.value) ? ["the values of the steps"] : []),
    ...(d.tokens.some((x) => x.value) ? ["the values"] : []),
    ...(d.seed ? ["the seed"] : []),
    ...(d.certificatePassword ? ["the certificate password"] : []),
  ];
}

export const withoutSecrets = (d: Draft): Draft => ({
  ...d,
  password: "",
  clientSecret: "",
  seed: "",
  certificatePassword: "",
  steps: d.steps.map((x) => ({ ...x, value: "" })),
  tokens: d.tokens.map((x) => ({ ...x, value: "" })),
});

/** The settings of an otpauth:// address replace those of the form. */
export const seedHasSettings = (d: Draft) => isAddress(d.seed);
