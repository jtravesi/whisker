# web

React + TypeScript + Vite frontend, implemented only from [docs/ui/](../docs/ui/README.md). Served by an unprivileged nginx container that also proxies `/api/` to the api service; it is the only published port of the stack (`APP_PORT`).

## Layout

| Path                          | Contents                                                                                |
| ----------------------------- | --------------------------------------------------------------------------------------- |
| `src/main.tsx`, `src/App.tsx` | Entry point and application shell (TanStack Query provider)                             |
| `src/theme.ts`                | Theme switch: `data-theme="dark"` (default) or `"light"` on `<html>`                    |
| `src/api/client.ts`           | Typed client (openapi-fetch). `schema.gen.ts` is generated from `docs/api/openapi.yaml` |
| `src/styles/tokens.css`       | Generated from `docs/ui/tokens.json` by `scripts/gen-tokens.ts`                         |
| `nginx/`                      | nginx configuration and security headers (CSP without `unsafe-inline` / `unsafe-eval`)  |

Fonts (Inter, JetBrains Mono) are self-hosted through `@fontsource` packages: no font CDN at runtime. The favicon is `docs/brand/favicon.svg`, used as-is.

## Code generation

After changing `docs/api/openapi.yaml` or `docs/ui/tokens.json`, run `make gen` from the repository root and commit the generated files. `make check` fails if they are out of date.

## Checks

`make check` runs, inside a container: generated-files freshness, ESLint, Prettier, `tsc`, Vitest and a production build. `make e2e` runs the Playwright tests in `e2e/` against a throwaway stack (`docker-compose.e2e.yml`).

## Dependencies

pnpm (version pinned in `web/Dockerfile` and `packageManager`). `pnpm-workspace.yaml` sets `minimumReleaseAge` so package versions published less than 14 days ago are refused.
