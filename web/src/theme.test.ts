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

describe("theme choice", () => {
  it("is remembered per browser", async () => {
    const { chooseTheme, storedTheme } = await import("./theme.ts");
    const root = document.createElement("html");
    window.localStorage.clear();
    expect(storedTheme()).toBe("dark");
    chooseTheme("light", root);
    expect(root.dataset.theme).toBe("light");
    expect(storedTheme()).toBe("light");
    window.localStorage.setItem("whisker.theme", "neon");
    expect(storedTheme()).toBe("dark");
  });
});
