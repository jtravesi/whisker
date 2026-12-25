// @vitest-environment node
import { describe, expect, it } from "vitest";

import { host, target } from "../../test/targets.ts";
import { testUser } from "../../test/testusers.ts";
import {
  askedAgain,
  certificateAskedAgain,
  draftOf,
  outsideHost,
  placeErrors,
  sendsTo,
  signsInWith,
  toInput,
  typedSecrets,
  withoutSecrets,
  type Draft,
} from "./form.ts";
import type { Settings } from "./format.ts";

const t = target({ sign_in_hosts: [host("login.example.com")] });
const START = { host: "staging.example.com", port: 443 };
const fresh = (change: Partial<Draft>): Draft => ({
  ...draftOf(null, t),
  name: "Admin",
  ...change,
});
const input = (change: Partial<Draft>) => toInput(fresh(change), t, null);

describe("toInput", () => {
  it("sends only what the method uses", () => {
    const all = {
      username: " ana ",
      password: "pw",
      clientSecret: "cs",
      loginUrl: " https://staging.example.com/login ",
      requestUrl: "https://staging.example.com/api/login",
      tokenUrl: "https://login.example.com/token",
      clientId: "app",
      seed: "JBSWY3DPEHPK3PXP",
      totp: true,
    };
    expect(input({ ...all, method: "login_page" })).toEqual({
      name: "Admin",
      method: "login_page",
      settings: {
        username: "ana",
        login_page: { url: "https://staging.example.com/login" },
        totp: { algorithm: "SHA1", digits: 6, period: 30 },
      },
      credentials: { password: "pw", totp_seed: "JBSWY3DPEHPK3PXP" },
    });
    // Client credentials has no user name, and no method like it has a code.
    expect(input({ ...all, method: "oauth2" })).toEqual({
      name: "Admin",
      method: "oauth2",
      settings: {
        oauth2: {
          token_url: "https://login.example.com/token",
          grant: "client_credentials",
          client_id: "app",
          client_auth: "body",
        },
      },
      credentials: { client_secret: "cs" },
    });
    expect(input({ ...all, method: "http_auth", domain: "EXAMPLE" })).toEqual({
      name: "Admin",
      method: "http_auth",
      settings: { username: "ana", http_auth: { scheme: "basic" } },
      credentials: { password: "pw" },
    });
    expect(input({ ...all, method: "client_certificate" })).toEqual({
      name: "Admin",
      method: "client_certificate",
      settings: { certificate: { hosts: [START] } },
    });
  });

  it("sends the steps with what each one needs, and their values in order", () => {
    const row = { selector: " #x ", seconds: "3", value: "" };
    const steps = [
      { ...row, id: 4, action: "value" as const, value: "acme" },
      { ...row, id: 2, action: "enter" as const },
      { ...row, id: 9, action: "wait" as const },
      { ...row, id: 1, action: "value" as const },
    ];
    const sent = input({ method: "login_page", steps });
    expect(sent.settings.login_page?.steps).toEqual([
      { action: "value", selector: "#x" },
      { action: "enter" },
      { action: "wait", seconds: 3 },
      { action: "value", selector: "#x" },
    ]);
    // All of them, so that the API says which one is missing.
    expect(sent.credentials?.step_values).toEqual(["acme", ""]);
    const errors = placeErrors(
      [
        { field: "steps", index: 1, reason: "invalid" },
        { field: "step_values", index: 1, reason: "required" },
      ],
      fresh({ steps }),
    );
    expect(errors).toEqual({
      "steps:2": "Enter a CSS selector, or an XPath that starts with //.",
      "step_values:1": "Enter the value.",
    });
  });

  it("leaves out the user name when the request or the script has no mark for it", () => {
    const d = { method: "login_request", username: "ana", body: '{"p":"{{password}}"}' } as const;
    expect(input(d).settings).not.toHaveProperty("username");
    // Only where whisker reads them: not in comments, or in what is disabled.
    const content = JSON.stringify({
      title: "{{username}}",
      parameters: { tokens: { username: "{{username}}", pass: "{{password}}" } },
      statements: [
        { elementType: "ZestComment", comment: "{{username}}" },
        { value: "{{username}}", enabled: false },
        null,
      ],
    });
    const of = (text: string) => {
      const script = { name: "a.zst", size: 1, content: text };
      return signsInWith(fresh({ method: "recorded_script", script }), null);
    };
    expect(of(content)).toEqual({ username: false, password: true });
    expect(of('{"statements":[{"value":"{{username}}"}]}').username).toBe(true);
    for (const bad of ["{{password}}", "null", "[1]", '{"statements":3,"parameters":4}'])
      expect(of(bad).password).toBe(false);
  });

  it("sends only hosts that the target still has", () => {
    const d = { tokenHosts: ["staging.example.com:443", "gone.example.com:443"] };
    expect(input({ method: "token", ...d }).settings.token?.hosts).toEqual([START]);
    // A sign-in host may receive a certificate, never a token.
    const login = ["login.example.com:443"];
    expect(input({ method: "token", tokenHosts: login }).settings.token?.hosts).toEqual([]);
    const cert = input({ usesCertificate: true, certificateHosts: login });
    expect(cert.settings.certificate?.hosts).toEqual([{ host: "login.example.com", port: 443 }]);
  });
});

describe("askedAgain", () => {
  const again = (saved: ReturnType<typeof testUser>, change: Partial<Draft> = {}) =>
    askedAgain({ ...draftOf(saved, t), ...change }, t, saved)?.why;

  it("asks when the address, the steps or the method change, and not for the rest", () => {
    const saved = testUser();
    expect(again(saved)).toBeUndefined();
    expect(again(saved, { name: "Other", username: "bob", check: "signed_in" })).toBeUndefined();
    expect(again(saved, { loginUrl: "https://staging.example.com/x" })).toBe(
      "You changed the login page URL.",
    );
    const steps = [{ id: 0, action: "password" as const, selector: "#p", seconds: "2", value: "" }];
    expect(again(saved, { steps })).toBe("You changed the steps.");
    expect(again(saved, { method: "http_auth" })).toBe("You changed the sign-in method.");
  });

  it.each<[string, Parameters<typeof testUser>[0], Partial<Draft>, string]>([
    [
      "login request",
      {
        method: "login_request",
        settings: {
          username: "a",
          login_request: {
            http_method: "POST",
            url: "https://staging.example.com/api",
            format: "json",
            body: '{"p":"{{password}}"}',
          },
        },
      },
      { body: '{"q":"{{password}}"}' },
      "You changed the login request.",
    ],
    [
      "OAuth",
      {
        method: "oauth2",
        settings: {
          oauth2: {
            token_url: "https://login.example.com/t",
            grant: "client_credentials",
            client_id: "app",
            client_auth: "body",
          },
        },
      },
      { tokenUrl: "https://staging.example.com/t" },
      "You changed the token URL.",
    ],
    [
      "token",
      {
        method: "token",
        settings: { token: { items: [{ kind: "cookie", name: "sid" }], hosts: [START] } },
      },
      { tokenHosts: ["staging.example.com:443", "api.staging.example.com:443"] },
      "You changed the hosts that receive the credentials.",
    ],
  ])("follows what the %s sends", (_, over, change, why) => {
    const saved = testUser(over);
    expect(again(saved)).toBeUndefined();
    expect(again(saved, change)).toBe(why);
  });

  it("asks for the credentials of a script when the script is another", () => {
    const saved = testUser({ method: "recorded_script", settings: { recorded_script: {} } });
    expect(again(saved)).toBeUndefined();
    const script = { name: "b.zst", size: 1, content: "{}" };
    expect(again(saved, { script })).toBe("You changed the recorded script.");
  });

  it("notices that the start URL of the target has another host", () => {
    const settings = (name: string): Settings => ({
      username: "a",
      http_auth: { scheme: "basic", host: { host: name, port: 443 } },
    });
    const of = (name: string) => testUser({ method: "http_auth", settings: settings(name) });
    expect(again(of("staging.example.com"))).toBeUndefined();
    expect(again(of("old.example.com"))).toBe("The target’s start URL has another host now.");
  });

  it("asks for the certificate only for new hosts", () => {
    const saved = testUser({
      settings: { ...testUser().settings, certificate: { hosts: [START] } },
    });
    const d = draftOf(saved, t);
    expect(certificateAskedAgain(d, t, saved)).toBeNull();
    const more = { ...d, certificateHosts: [...d.certificateHosts, "login.example.com:443"] };
    expect(certificateAskedAgain(more, t, saved)?.address).toBe(true);
    expect(askedAgain(more, t, saved)).toBeNull();
  });
});

it("knows the hosts that receive the credentials and those outside the target", () => {
  expect(sendsTo(fresh({ loginUrl: "https://Staging.example.com/in" }), t)).toEqual([
    "staging.example.com:443",
  ]);
  expect(sendsTo(fresh({ loginUrl: "htps//staging" }), t)).toEqual([]);
  const certificateHosts = ["login.example.com:443"];
  expect(
    sendsTo(fresh({ loginUrl: "https://a.test/", usesCertificate: true, certificateHosts }), t),
  ).toEqual(["a.test:443", "login.example.com:443"]);
  expect(outsideHost("https://login.example.com/u", t)).toBeNull();
  expect(outsideHost("https://login.example.com:8443/u", t)).toEqual({
    host: "login.example.com",
    port: 8443,
  });
});

it("forgets what was typed and names it", () => {
  const d = fresh({ password: "a", seed: "b", username: "ana" });
  expect(typedSecrets(d)).toEqual(["the password", "the seed"]);
  expect(typedSecrets(withoutSecrets(d))).toEqual([]);
  expect(withoutSecrets(d).username).toBe("ana");
});
