# backend

Go services: `api` (REST API, `cmd/api`) and `worker` (scan pipelines, `cmd/worker`), built into one image. See [docs/architecture.md](../docs/architecture.md).

## Layout
| Path | Contents |
|---|---|
| `cmd/api` | API server. Subcommands: `serve` (default), `migrate`, `healthcheck`, `users create` / `users reset-mfa`, `secrets generate-key` |
| `cmd/scopegateway` | Scope-gateway: the proxy of the scans of targets, which enforces their scope. It also looks up the hosts of targets for the api. Subcommand: `healthcheck` |
| `cmd/worker` | Worker service: extracts uploads, runs the scan tools and stores what they find |
| `internal/auth` | Accounts, Argon2id passwords, sign-in and lockout, sessions, first-admin bootstrap (F-001) |
| `internal/audit` | Append-only audit log writer and reader (SEC-60) |
| `internal/secrets` | AES-256-GCM encryption of secrets at rest with `SECRETS_ENCRYPTION_KEY` (SEC-40) |
| `internal/logintests` | Login tests of test users (F-008): what the api needs, and the queue that the worker runs |
| `internal/config` | Configuration from environment variables (secrets never logged) |
| `internal/httpapi` | Handlers and middleware: authorization from the OpenAPI security scopes, CSRF and origin checks, schema validation. `api.gen.go` is generated from `docs/api/openapi.yaml` |
| `internal/db` | Connection pool and goose migrations (`migrations/`, embedded) |
| `internal/db/queries` | Hand-written SQL; `internal/db/sqlc` is generated from it |
| `internal/logging` | Structured JSON logger |
| `internal/dbtest` | Throwaway databases for integration tests |

## Code generation
Spec-first: change `docs/api/openapi.yaml`, SQL queries or migrations, then run `make gen` from the repository root and commit the generated files. `make check` fails if they are out of date.

Tools (oapi-codegen, sqlc) are declared with `tool` directives in `go.mod`, so their versions are locked in `go.sum`.

## Migrations
SQL files in `internal/db/migrations`, named `NNNNN_description.sql` with `-- +goose Up` / `-- +goose Down` sections. The one-shot `migrate` service applies them before `api` and `worker` start.

## Tests
`make check` runs golangci-lint and `go test -race` inside containers, with an ephemeral PostgreSQL for integration tests (`TEST_DATABASE_URL`). Each integration test creates and drops its own database.
