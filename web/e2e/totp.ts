// RFC 6238 TOTP for the tests (SHA-1, 6 digits, 30 s), from the setup key
// the page shows.
import { createHmac } from "node:crypto";

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32(input: string): Buffer {
  let bits = "";
  for (const ch of input.replace(/\s|=/g, "").toUpperCase()) {
    const v = ALPHABET.indexOf(ch);
    if (v < 0) throw new Error(`invalid base32: ${ch}`);
    bits += v.toString(2).padStart(5, "0");
  }
  const bytes: number[] = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(bytes);
}

export function stepAt(ms: number): number {
  return Math.floor(ms / 1000 / 30);
}

/** The oldest step that whisker still takes, unless it is about to end. */
export function firstStep(ms: number): number {
  return stepAt(ms - 25_000);
}

export function totp(secret: string, step: number): string {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const h = createHmac("sha1", base32(secret)).update(msg).digest();
  const off = (h[h.length - 1] ?? 0) & 0x0f;
  const code = (h.readUInt32BE(off) & 0x7fffffff) % 1_000_000;
  return String(code).padStart(6, "0");
}
