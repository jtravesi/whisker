// @vitest-environment node
import { expect, it } from "vitest";

import { certificateState, expiryText, fieldErrorText, tokenExpiry } from "./format.ts";

const now = Date.parse("2027-03-10T10:15:00Z");
const after = (ms: number) => new Date(now + ms).toISOString();
const HOUR = 3_600_000;

it("warns about a certificate from 30 days before", () => {
  expect(certificateState(after(31 * 24 * HOUR), now).kind).toBe("valid");
  expect(certificateState(after(9 * 24 * HOUR - 1), now)).toEqual({ kind: "soon", days: 9 });
  expect(certificateState(after(HOUR), now)).toEqual({ kind: "soon", days: 1 });
  expect(certificateState(after(0), now).kind).toBe("expired");
});

it("reads when a token ends, if it says it", () => {
  const jwt = (claims: unknown) =>
    `Bearer h.${Buffer.from(JSON.stringify(claims)).toString("base64url")}.s`;
  expect(tokenExpiry(jwt({ exp: 1804672800, name: "Zoë?>" }))).toBe("2027-03-10T10:00:00.000Z");
  for (const no of ["", "abc", "a.b.c", jwt({}), jwt({ exp: "1" }), jwt(null), jwt({ exp: 1e300 })])
    expect(tokenExpiry(no)).toBeUndefined();
});

it("says when a pasted token ends", () => {
  expect(expiryText(undefined, "cookie", now).text).toBe(
    "whisker cannot read when this cookie expires.",
  );
  const soon = expiryText(after(75 * 60_000), "token", now);
  expect(soon.tone).toBe("warning");
  expect(soon.text).toContain("in 1 h 15 min. A long scan may lose the session.");
  expect(expiryText(after(-HOUR), "token", now).tone).toBe("error");
  expect(expiryText(after(48 * HOUR), "token", now)).toMatchObject({ tone: "info" });
});

it("numbers the statements of a script from 1", () => {
  const text = fieldErrorText({
    field: "script",
    reason: "statement_not_allowed",
    index: 13,
    detail: "ZestActionInvoke",
  });
  expect(text).toContain("Statement 14, ZestActionInvoke, does more than drive the browser.");
});
