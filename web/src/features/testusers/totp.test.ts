// @vitest-environment node
import { expect, it } from "vitest";

import { codeAt, parseSeed } from "./totp.ts";

const base = { algorithm: "SHA1", digits: 6, period: 30 } as const;
// Seeds and codes of RFC 6238, appendix B.
const SHA1 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const SHA256 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";

it("makes the codes of the standard", async () => {
  const code = async (text: string, settings: Parameters<typeof parseSeed>[1], at: number) => {
    const seed = parseSeed(text, settings);
    return seed && codeAt(seed, at * 1000);
  };
  expect(await code(SHA1, { ...base, digits: 8 }, 59)).toBe("94287082");
  expect(await code(SHA1, { ...base, digits: 8 }, 1111111109)).toBe("07081804");
  expect(await code(SHA256, { algorithm: "SHA256", digits: 8, period: 30 }, 59)).toBe("46119246");
  // As people copy them.
  expect(await code("gezd gnbv-gy3t qojq gezd gnbv gy3t qojq==", base, 59)).toBe("287082");
});

it("reads seeds of any length as authenticator apps do", () => {
  // The same bytes as in TestSeed of backend/internal/signin.
  const key = parseSeed("JBSWY3DPEHPK3PXPJBSWY3", base)?.key;
  expect(key && Buffer.from(key).toString("hex")).toBe("48656c6c6f21deadbeef48656c");
});

it("takes the settings of an otpauth address", () => {
  const url = `otpauth://totp/Shop:ana?secret=${SHA1}&algorithm=sha-512&digits=8&period=60`;
  expect(parseSeed(url, base)).toMatchObject({ algorithm: "SHA512", digits: 8, period: 60 });
  expect(parseSeed(`OTPAUTH://totp/x?secret=${SHA1}`, { ...base, digits: 8 })?.digits).toBe(6);
});

it.each([
  "",
  "JBSW",
  "not base32 !",
  "JBSWY3DPEHPK3PX1",
  `otpauth://hotp/x?secret=${SHA1}&counter=1`,
  "otpauth://totp/x",
  `otpauth://totp/x?secret=${SHA1}&digits=7`,
  `otpauth://totp/x?secret=${SHA1}&digits=6.0`,
  `otpauth://totp/x?secret=${SHA1}&algorithm=MD5`,
])("refuses %j", (text) => {
  expect(parseSeed(text, base)).toBeNull();
});
