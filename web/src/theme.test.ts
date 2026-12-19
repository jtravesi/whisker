import { describe, expect, it } from "vitest";

import { applyTheme, DEFAULT_THEME } from "./theme.ts";

describe("theme", () => {
  it("defaults to dark", () => {
    expect(DEFAULT_THEME).toBe("dark");
    const root = document.createElement("html");
    expect(applyTheme(DEFAULT_THEME, root)).toBe("dark");
    expect(root.dataset.theme).toBe("dark");
  });

  it("applies light when selected", () => {
    const root = document.createElement("html");
    applyTheme("light", root);
    expect(root.dataset.theme).toBe("light");
  });

  it("falls back to dark for unknown values", () => {
    const root = document.createElement("html");
    expect(applyTheme("neon", root)).toBe("dark");
    expect(root.dataset.theme).toBe("dark");
  });
});
