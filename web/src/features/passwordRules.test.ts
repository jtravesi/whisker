import { describe, expect, it } from "vitest";

import { allMet, checkPassword } from "./passwordRules.ts";

describe("password rules", () => {
  it("checks length, username and confirmation", () => {
    expect(checkPassword("jose", "short", "short")).toEqual({
      length: false,
      notUsername: true,
      match: true,
    });
    expect(checkPassword("jose", "a".repeat(129), "")).toMatchObject({
      length: false,
      match: false,
    });
    expect(checkPassword("administrator", "Administrator", "Administrator").notUsername).toBe(
      false,
    );
    expect(checkPassword("jose", "é".repeat(12), "é".repeat(12)).length).toBe(true);
    const ok = checkPassword("jose", "a long new password", "a long new password");
    expect(allMet(ok)).toBe(true);
    expect(allMet(checkPassword("jose", "a long new password", "a long new passwor"))).toBe(false);
  });
});
