const REPOSITORY = "https://github.com/jtravesi/whisker";

/**
 * Where the source code of a published version is: its tag, or the main branch
 * for a build between releases, such as 0.6.0-dev (F-016). Whoever runs a
 * modified version sets another address with SOURCE_URL.
 */
export function sourceOf(version: string): string {
  return `${REPOSITORY}/tree/${version.includes("-") ? "main" : `v${version}`}`;
}
