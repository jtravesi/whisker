// Generates CSS custom properties from docs/ui/tokens.json (Claude Design handoff).
//
// Usage: node scripts/gen-tokens.ts <tokens.json> <output.css>
//
// Dark is the default theme; light applies with <html data-theme="light">.
// Only tokens present in tokens.json are emitted: nothing is invented here.

import { readFileSync, writeFileSync } from "node:fs";

type ColorMap = Record<string, string>;
type NestedColorMap = Record<string, ColorMap>;

export interface Tokens {
  font: { ui: string; mono: string };
  radius: Record<string, number>;
  space: number[];
  themes: Record<string, ColorMap>;
  severity: Record<string, NestedColorMap>;
  status: Record<string, NestedColorMap>;
  brand?: { wordmark?: { weight?: number; "letter-spacing"?: string } };
}

export const THEMES = ["dark", "light"] as const;
export type Theme = (typeof THEMES)[number];

const NAME = /^[a-z0-9]+(-[a-z0-9]+)*$/;
const HEX = /^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/;
// rgba() with integer channels and an alpha between 0 and 1 (shadows, overlays).
const RGBA = /^rgba\((?:\d{1,3},){3}(?:0|1|0?\.\d+)\)$/;
const FONT = /^[A-Za-z0-9 ]+$/;
const LENGTH = /^-?\d*\.?\d+(?:em|rem|px)$/;

function name(n: string): string {
  if (!NAME.test(n)) throw new Error(`invalid token name: ${JSON.stringify(n)}`);
  return n;
}

function color(v: string, where: string): string {
  if (HEX.test(v)) return v.toUpperCase();
  if (RGBA.test(v)) return v;
  throw new Error(`invalid color for ${where}: ${JSON.stringify(v)}`);
}

function px(v: number, where: string): string {
  if (!Number.isFinite(v) || v < 0) throw new Error(`invalid size for ${where}: ${v}`);
  return `${v}px`;
}

function font(v: string, fallback: string): string {
  if (!FONT.test(v)) throw new Error(`invalid font family: ${JSON.stringify(v)}`);
  return `"${v}", ${fallback}`;
}

/** Custom property declarations for one theme, in a stable order. */
export function themeDeclarations(tokens: Tokens, theme: Theme): string[] {
  const out: string[] = [`color-scheme: ${theme};`];
  for (const [k, v] of Object.entries(tokens.themes[theme] ?? {})) {
    out.push(`--color-${name(k)}: ${color(v, `themes.${theme}.${k}`)};`);
  }
  for (const group of ["severity", "status"] as const) {
    for (const [level, parts] of Object.entries(tokens[group][theme] ?? {})) {
      for (const [part, v] of Object.entries(parts)) {
        out.push(
          `--${group}-${name(level)}-${name(part)}: ${color(v, `${group}.${theme}.${level}.${part}`)};`,
        );
      }
    }
  }
  return out;
}

export function buildCss(tokens: Tokens): string {
  const global: string[] = [
    `--font-ui: ${font(tokens.font.ui, "system-ui, sans-serif")};`,
    `--font-mono: ${font(tokens.font.mono, "ui-monospace, monospace")};`,
  ];
  for (const [k, v] of Object.entries(tokens.radius)) {
    global.push(`--radius-${name(k)}: ${px(v, `radius.${k}`)};`);
  }
  tokens.space.forEach((v, i) => global.push(`--space-${i + 1}: ${px(v, `space[${i}]`)};`));

  const wordmark = tokens.brand?.wordmark;
  if (wordmark?.weight !== undefined) {
    if (!Number.isInteger(wordmark.weight)) throw new Error("invalid wordmark weight");
    global.push(`--wordmark-weight: ${wordmark.weight};`);
  }
  const spacing = wordmark?.["letter-spacing"];
  if (spacing !== undefined) {
    if (!LENGTH.test(spacing)) throw new Error("invalid wordmark letter-spacing");
    global.push(`--wordmark-letter-spacing: ${spacing};`);
  }

  const block = (selector: string, decls: string[]) =>
    `${selector} {\n${decls.map((d) => `  ${d}`).join("\n")}\n}\n`;

  return [
    "/* Generated from docs/ui/tokens.json by scripts/gen-tokens.ts. Do not edit: run `make gen`. */\n",
    block(":root", global),
    // Dark is the default: applies unless the light theme is selected.
    block(':root:not([data-theme="light"])', themeDeclarations(tokens, "dark")),
    block(':root[data-theme="light"]', themeDeclarations(tokens, "light")),
  ].join("\n");
}

/** Theme groups that tokens.json does not define (design gaps to report). */
export function missingThemeGroups(tokens: Tokens): string[] {
  const missing: string[] = [];
  for (const theme of THEMES) {
    if (!tokens.themes[theme]) missing.push(`themes.${theme}`);
    for (const group of ["severity", "status"] as const) {
      if (!tokens[group][theme]) missing.push(`${group}.${theme}`);
    }
  }
  return missing;
}

if (import.meta.main) {
  const [input, output] = process.argv.slice(2);
  if (!input || !output) {
    console.error("usage: node scripts/gen-tokens.ts <tokens.json> <output.css>");
    process.exit(2);
  }
  const tokens = JSON.parse(readFileSync(input, "utf8")) as Tokens;
  for (const gap of missingThemeGroups(tokens)) {
    // Not invented here: needs a Claude Design iteration (docs/ui/README.md).
    console.warn(`warning: docs/ui/tokens.json has no ${gap}; its CSS variables are undefined`);
  }
  writeFileSync(output, buildCss(tokens));
}
