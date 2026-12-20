// Theme switch for the design tokens (docs/ui/README.md): dark is the
// default, light is selected with data-theme="light" on <html>. The choice
// is a per-browser convenience kept in localStorage; it may be unavailable
// (private mode, blocked storage), so every access is guarded.

export type Theme = "dark" | "light";

export const DEFAULT_THEME: Theme = "dark";
const STORAGE_KEY = "whisker.theme";

export function isTheme(value: unknown): value is Theme {
  return value === "dark" || value === "light";
}

/** Applies a theme to the document root; unknown values fall back to dark. */
export function applyTheme(theme: unknown, root: HTMLElement = document.documentElement): Theme {
  const resolved = isTheme(theme) ? theme : DEFAULT_THEME;
  root.dataset.theme = resolved;
  return resolved;
}

export function storedTheme(): Theme {
  try {
    const value = window.localStorage.getItem(STORAGE_KEY);
    return isTheme(value) ? value : DEFAULT_THEME;
  } catch {
    return DEFAULT_THEME;
  }
}

/** Applies and remembers the theme chosen in the user menu. */
export function chooseTheme(theme: Theme, root: HTMLElement = document.documentElement): Theme {
  try {
    window.localStorage.setItem(STORAGE_KEY, theme);
  } catch {
    // Storage unavailable: the theme still applies for this page.
  }
  return applyTheme(theme, root);
}

export function currentTheme(root: HTMLElement = document.documentElement): Theme {
  return isTheme(root.dataset.theme) ? root.dataset.theme : DEFAULT_THEME;
}
