// The one-time code of a seed while it is being typed, to compare it with
// the phone (F-008). The browser works it out: the seed is not sent anywhere
// for this. It follows parseSeed in backend/internal/signin/totp.go.

export type Algorithm = "SHA1" | "SHA256" | "SHA512";

export interface TotpSettings {
  algorithm: Algorithm;
  digits: number;
  period: number;
}

export interface Seed extends TotpSettings {
  key: Uint8Array<ArrayBuffer>;
}

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const MIN_BYTES = 5;
const MAX_BYTES = 128;

export const isAddress = (seed: string) => /^otpauth:\/\//i.test(seed.trim());

function base32(text: string): Uint8Array<ArrayBuffer> | null {
  const clean = text.replace(/[ -]/g, "").replace(/=+$/, "").toUpperCase();
  const out = new Uint8Array(Math.floor((clean.length * 5) / 8));
  if (out.length < MIN_BYTES || out.length > MAX_BYTES) return null;
  let bits = 0;
  let value = 0;
  let n = 0;
  for (const c of clean) {
    const digit = ALPHABET.indexOf(c);
    if (digit < 0) return null;
    value = ((value << 5) | digit) & 0xfff;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out[n++] = (value >> bits) & 0xff;
    }
  }
  return out;
}

/** Reads a seed: Base32 text, or an otpauth:// address, which has its own settings. */
export function parseSeed(text: string, settings: TotpSettings): Seed | null {
  if (!isAddress(text)) {
    const key = base32(text.trim());
    return key && { ...settings, key };
  }
  let url: URL;
  try {
    // Browsers do not agree on the host of schemes that they do not know.
    url = new URL(text.trim().replace(/^otpauth:/i, "https:"));
  } catch {
    return null;
  }
  if (url.host.toLowerCase() !== "totp") return null;
  const q = url.searchParams;
  const algorithm = (q.get("algorithm") || "SHA1").toUpperCase().replaceAll("-", "");
  const number = (name: string, usual: number) => {
    const text = q.get(name) || String(usual);
    return /^\d+$/.test(text) ? Number(text) : 0;
  };
  const digits = number("digits", 6);
  const period = number("period", 30);
  const key = base32(q.get("secret") ?? "");
  if (algorithm !== "SHA1" && algorithm !== "SHA256" && algorithm !== "SHA512") return null;
  if (!key || (digits !== 6 && digits !== 8) || (period !== 30 && period !== 60)) return null;
  return { algorithm, digits, period, key };
}

/** The code at a time, in milliseconds (RFC 6238). */
export async function codeAt(seed: Seed, now: number): Promise<string> {
  const counter = new DataView(new ArrayBuffer(8));
  counter.setBigUint64(0, BigInt(Math.floor(now / 1000 / seed.period)));
  const hash = seed.algorithm.replace("SHA", "SHA-");
  const key = await crypto.subtle.importKey("raw", seed.key, { name: "HMAC", hash }, false, [
    "sign",
  ]);
  const mac = new DataView(await crypto.subtle.sign("HMAC", key, counter));
  const offset = mac.getUint8(mac.byteLength - 1) & 0x0f;
  const number = (mac.getUint32(offset) & 0x7fffffff) % 10 ** seed.digits;
  return String(number).padStart(seed.digits, "0");
}

/** Browsers have no cryptography on pages without HTTPS. */
export const canMakeCodes = () => globalThis.crypto?.subtle !== undefined;
