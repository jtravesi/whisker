// @vitest-environment node
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

import { buildCss, missingThemeGroups, THEMES, type Tokens } from "./gen-tokens.ts";

const tokensPath = fileURLToPath(new URL("../../docs/ui/tokens.json", import.meta.url));
const tokens = JSON.parse(readFileSync(tokensPath, "utf8")) as Tokens;
const css = buildCss(tokens);

/** Body of the CSS block for a selector. */
function block(selector: string): string {
  const start = css.indexOf(`${selector} {`);
  expect(start, `block ${selector}`).toBeGreaterThanOrEqual(0);
  return css.slice(start, css.indexOf("}", start));
}

const selectors = {
  dark: ':root:not([data-theme="light"])',
  light: ':root[data-theme="light"]',
} as const;

describe("gen-tokens", () => {
  it("emits every theme color for both themes", () => {
    for (const theme of THEMES) {
      const body = block(selectors[theme]);
      for (const [key, value] of Object.entries(tokens.themes[theme] ?? {})) {
        expect(body).toContain(
          `--color-${key}: ${value.startsWith("#") ? value.toUpperCase() : value};`,
        );
      }
      expect(body).toContain(`color-scheme: ${theme};`);
    }
  });

  it("emits severity and status colors for every theme that defines them", () => {
    for (const theme of THEMES) {
      const body = block(selectors[theme]);
      for (const group of ["severity", "status"] as const) {
        for (const [level, parts] of Object.entries(tokens[group][theme] ?? {})) {
          for (const [part, value] of Object.entries(parts)) {
            expect(body).toContain(`--${group}-${level}-${part}: ${value.toUpperCase()};`);
          }
        }
      }
    }
  });

  it("emits fonts, radius and spacing globally", () => {
    const body = block(":root");
    expect(body).toContain(`--font-ui: "${tokens.font.ui}"`);
    expect(body).toContain(`--font-mono: "${tokens.font.mono}"`);
    for (const [key, value] of Object.entries(tokens.radius)) {
      expect(body).toContain(`--radius-${key}: ${value}px;`);
    }
    tokens.space.forEach((value, i) => expect(body).toContain(`--space-${i + 1}: ${value}px;`));
  });

  it("reports theme groups missing from tokens.json", () => {
    const partial = structuredClone(tokens);
    delete partial.status.light;
    expect(missingThemeGroups(partial)).toContain("status.light");
  });

  it("rejects values that are not plain tokens", () => {
    const bad = structuredClone(tokens);
    bad.themes.dark = { bg: "red; } body { display: none" };
    expect(() => buildCss(bad)).toThrow(/invalid color/);
    bad.themes.dark = { bg: "rgba(0,0,0,.5); } body { display: none" };
    expect(() => buildCss(bad)).toThrow(/invalid color/);

    const badName = structuredClone(tokens);
    badName.radius = { "x;y": 1 };
    expect(() => buildCss(badName)).toThrow(/invalid token name/);
  });
});
