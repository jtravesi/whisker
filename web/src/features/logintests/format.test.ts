import { describe, expect, it } from "vitest";

import { host, privateHost, target } from "../../test/targets.ts";
import { loginTest } from "../../test/testusers.ts";
import {
  beforeText,
  clockText,
  explain,
  fixOf,
  secondsText,
  tookText,
  whyNotReady,
  type LoginTest,
  type Reason,
} from "./format.ts";

const failed = (reason: Reason, extra: Partial<LoginTest> = {}) =>
  loginTest({ status: "failed", reason, ...extra });

describe("login test texts", () => {
  it("formats times", () => {
    expect(secondsText(1234)).toBe("1.2 s");
    expect(clockText(42.9)).toBe("0:42");
    expect(clockText(180)).toBe("3:00");
    expect(clockText(-5)).toBe("0:00");
    expect(tookText("2026-12-04T10:14:00Z", "2026-12-04T10:14:18Z")).toBe("18 s");
    expect(tookText("2026-12-04T10:14:00Z", "2026-12-04T10:15:05Z")).toBe("1 min 5 s");
  });

  it("says what the page did without the session", () => {
    const proof = { url: "x", sign_in_form: false, cookies: [], headers: [] };
    const before = (without: { status: number; location?: string }, form = false) =>
      beforeText({ ...proof, sign_in_form: form, with: { status: 200 }, without });
    expect(before({ status: 302, location: "https://a.example.com/login" })).toBe(
      "Before, it redirected to /login.",
    );
    expect(before({ status: 200 }, true)).toBe("Before, it asked to sign in.");
    expect(before({ status: 401 })).toBe("Before, it answered 401.");
    expect(before({ status: 0 })).toBe("Before, the server refused the connection.");
    expect(before({ status: 200 })).toBe("");
  });

  it.each([
    [failed("credentials_refused", { detail: "Invalid" }), /answered “Invalid”/, "credentials"],
    [failed("code_refused"), /code was not accepted/, "code"],
    [failed("certificate_refused", { detail: "unknown CA" }), /\(unknown CA\)/, "certificate"],
    [failed("person_needed", { detail: "CAPTCHA" }), /solve a CAPTCHA/, "token"],
    [failed("person_needed", { detail: "Code by SMS" }), /says “Code by SMS”/, "token"],
    [failed("no_session"), /no cookie or token/, "check"],
    [failed("field_not_found"), /No field for the user name/, "steps"],
    [failed("field_not_found", { position: 1 }), /^Step 2 did not find/, "steps"],
    [failed("timeout"), /3 minute limit/, undefined],
    [
      failed("page_not_reached", { url: "https://a.example.com/x" }),
      /could not be opened/,
      undefined,
    ],
    [failed("address_not_approved"), /new private address/, undefined],
    [failed("tool_error"), /says nothing about the sign-in/, undefined],
    [loginTest({ status: "not_confirmed", reason: "nothing_changes" }), /look the same/, "check"],
    [loginTest({ status: "not_confirmed", reason: "check_always_same" }), /cannot tell/, "check"],
  ])("explains a reason and its fix (%#)", (test, text, fix) => {
    const why = explain(test, "login_page");
    expect(why.text).toMatch(text);
    expect(why.fix?.to).toBe(fix);
    expect(why.todo).not.toBe("");
  });

  it("names why a request did not arrive", () => {
    const text = (connection_problem: NonNullable<LoginTest["connection_problem"]>) =>
      explain(
        failed("page_not_reached", { url: "https://a.example.com/x", connection_problem }),
        "login_page",
      ).text;
    expect(text("unreachable")).toMatch(/did not accept the connection/);
    expect(text("path_not_allowed")).toMatch(/not in the scope/);
    expect(text("address_not_allowed")).toMatch(/can never be scanned/);
    expect(
      explain(
        failed("page_not_reached", { url: "https://a.example.com/x", detail: "503" }),
        "token",
      ).text,
    ).toBe("https://a.example.com/x answered with the error 503.");
  });

  it("depends on the method", () => {
    const missing = failed("field_not_found", { position: 0 });
    expect(explain(missing, "recorded_script").fix?.to).toBe("script");
    expect(explain(failed("no_session"), "login_request").fix?.to).toBe("settings");
    expect(explain(failed("person_needed"), "token").fix).toBeUndefined();
  });

  it("does not say that a session was missing when the application refused it", () => {
    const why = (method: Parameters<typeof explain>[1]) => explain(failed("no_session"), method);
    expect(why("oauth2").text).toMatch(/that the application accepts/);
    expect(why("oauth2").todo).toMatch(/scopes/);
    expect(why("login_request").todo).toMatch(/header that sends it/);
  });

  it("does not suppose that there is a client certificate", () => {
    const why = (method: Parameters<typeof explain>[1]) =>
      explain(failed("certificate_refused"), method);
    expect(why("login_page").text).toMatch(/asks for a client certificate, or rejected/);
    expect(why("login_page").fix).toEqual({ label: "Edit certificate", to: "certificate" });
    expect(why("client_certificate").text).toMatch(/^The server rejected/);
  });

  it("says first that a host has a forbidden address", () => {
    const why = explain(
      failed("credentials_refused", {
        detail: "Invalid",
        connection_problem: "address_not_allowed",
      }),
      "login_page",
    );
    expect(why.title).toBe("Address that can never be scanned");
    expect(why.fix).toBeUndefined();
  });

  it("does not quote an answer when nothing was sent", () => {
    const why = explain(
      failed("field_not_found", {
        detail: "Help getting started",
        steps: [{ step: "username", state: "failed" }],
      }),
      "login_page",
    );
    expect(why.text).toBe("No field for the user name on the page.");
    expect(why.todo).toMatch(/^Check that the login page URL opens the form/);
    expect(why.fix?.to).toBe("settings");
  });

  it("suggests the API for a check without a browser", () => {
    const same = loginTest({ status: "not_confirmed", reason: "nothing_changes" });
    expect(explain(same, "login_page").todo).toMatch(/such as “Sign out”/);
    expect(explain(same, "login_request").todo).toMatch(/address of its API/);
  });

  it("ends a sentence only once", () => {
    const test = failed("credentials_refused", { detail: "Invalid user name or password." });
    expect(explain(test, "login_page").text).toBe(
      "The page answered “Invalid user name or password”.",
    );
  });

  it("offers the host that was blocked", () => {
    const sso = { host: "login.example.com", port: 443 };
    expect(explain(failed("host_out_of_scope", { host: sso }), "login_page").addHost).toEqual(sso);
    expect(explain(failed("host_out_of_scope"), "login_page").addHost).toBeUndefined();
  });

  it("knows when a target is not ready", () => {
    const authorised = { authorisation_state: "authorised" } as const;
    expect(whyNotReady(target())).toMatch(/authorisation/);
    expect(whyNotReady(target({ ...authorised }))).toBe("");
    expect(whyNotReady(target({ ...authorised, sign_in_hosts: [privateHost("pending")] }))).toMatch(
      /admin to approve/,
    );
    const old = host("a.example.com", 443, { status: "unchecked" });
    expect(whyNotReady(target({ ...authorised, hosts: [old] }))).toMatch(/checked/);
  });

  it("only takes the fixes that it knows", () => {
    expect(fixOf({ fix: "steps" })).toBe("steps");
    expect(fixOf({ fix: "anything" })).toBeUndefined();
    expect(fixOf(null)).toBeUndefined();
  });
});
