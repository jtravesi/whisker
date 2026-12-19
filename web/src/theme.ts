// Theme switch for the design tokens (docs/ui/README.md): dark is the
// default, light is selected with data-theme="light" on <html>.

export type Theme = "dark" | "light";

export const DEFAULT_THEME: Theme = "dark";

export function isTheme(value: unknown): value is Theme {
  return value === "dark" || value === "light";
}

/** Applies a theme to the document root; unknown values fall back to dark. */
export function applyTheme(theme: unknown, root: HTMLElement = document.documentElement): Theme {
  const resolved = isTheme(theme) ? theme : DEFAULT_THEME;
  root.dataset.theme = resolved;
  return resolved;
}
