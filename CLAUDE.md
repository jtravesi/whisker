# CLAUDE.md

Guidance for Claude Code in this repository. Read it at the start of every session.

## Project
**whisker**: open source tool (AGPL-3.0) that **aggregates open source security tools** to analyse web applications: SAST (Opengrep, plus SCA and secrets scanning), DAST (OWASP ZAP and targeted tools) in black box, gray box and white box modes. It unifies all results in a web dashboard for triage and reporting. Every finding is mapped to **CWE (MITRE)** and **OWASP Top 10:2025** and scored with **CVSS**.

## Source of truth
| File | Contents |
|---|---|
| `docs/specs.md` | What the tool does: features with IDs (`F-xxx`), requirements, acceptance criteria |
| `docs/architecture.md` | How it is built: components, data model, Docker deployment, decisions (diagram in `docs/architecture.svg`) |
| `docs/api/openapi.yaml` | API contract (spec-first). Change it first, then regenerate code with oapi-codegen |
| `docs/security.md` | Security requirements for the tool itself and for its scanning behaviour |
| `docs/roadmap.md` | Versions from 0.1 to 1.0, what goes in each |
| `docs/ui/` | Design handoff from Claude Design. Each version adds its screens here before they are implemented |
| `docs/brand/` | Logo, wordmark, app icon and favicon (SVG). Use as-is |

If code and docs disagree, stop and ask. Never silently change a documented decision: propose the change and update the relevant document in the same PR.

## Getting started (first session)
Start with: "Read CLAUDE.md and docs/. Enter plan mode and plan the first open items of version 0.1 in docs/roadmap.md." Begin with the Makefile, Docker Compose and the Go/React skeletons, then follow the 0.1 list in order.

## Language
Everything in the repo is written in **English**: code, comments, docs, commits, issues, PRs.

## Versions
- Work is organised by **versions**, from `0.1` up to the `1.0` release.
- Each version in `docs/roadmap.md` lists the features (`F-xxx`) it delivers. A GitHub milestone with the same name (`v0.1`, `v0.2`...) groups its issues.
- SemVer. Tag `v0.x.0` when a version's scope is complete.

## No CI/CD until 1.0
- There are **no GitHub Actions workflows** before the 1.0 release, to keep iteration fast. Do not add any.
- Quality gates run **locally** instead: `make check` must pass before every commit that goes into a PR, except in PRs that only change text or documentation (Markdown files, diagrams). `docs/api/openapi.yaml` and `docs/ui/tokens.json` generate code, so they are not documentation here.
- CI/CD (tests, image builds, signing, SBOM, dogfooding scans) is part of the 1.0 scope.

## Workflow
1. Work is picked from the current version in `docs/roadmap.md`. Each task references one or more feature IDs from `docs/specs.md`.
2. If the feature lacks clear acceptance criteria, update `docs/specs.md` first (separate `docs:` PR) and get approval.
3. Enter plan mode, present the plan (files, steps, tests) and wait for approval before coding.
4. Short-lived branch from `main`: `feat/F-012-short-name`, `fix/...`, `docs/...`, `chore/...`.
5. Conventional Commits (`feat(correlation): ...`). Small PRs, one feature or one slice of a feature. **No AI attribution**: commit messages and PR descriptions must not include `Co-Authored-By` trailers, "Generated with" lines or any other attribution to Claude or AI tools.
6. Before opening a PR: `make check` green (not needed when it only changes text or documentation), run `/code-review` and `/security-review`.
7. Fill in the PR template, including the security section. Squash merge after review.
8. Add a line under "Unreleased" in `CHANGELOG.md` when a PR changes something users notice. Update `docs/` in the same PR when behaviour, data model, architecture or security requirements change. Tick the feature in `docs/roadmap.md` when done.

## Commands
Defined in v0.1 (backend in Go, frontend in React + TypeScript). Everything runs in Docker:
- `make up` / `make down`: start/stop the stack (`docker compose`)
- `make gen`: regenerate code from `docs/api/openapi.yaml`, SQL queries and migrations (commit the result)
- `make check`: lint, type check, tests and generated-code freshness, inside containers
- `make secret-key`: print a new `SECRETS_ENCRYPTION_KEY` for `.env`
- `make e2e`: browser end-to-end tests (Playwright) on a throwaway stack. Run it once for each PR that changes the UI, the API or the Docker files, on the final code after the reviews. Tests that are not about signing in reuse the admin's session (`openAsAdmin`)
- `make test-targets`: start the local vulnerable apps used by integration tests

## Non-negotiable rules
- **Docker only.** Every component and every scanner runs in a container. No host installs required beyond Docker and Make.
- **No environment-specific data in the repo.** No hostnames, IPs, domains, credentials or configs of any real deployment (including the maintainer's homelab). Configuration comes from environment variables; ship `.env.example` with placeholders only.
- **Scope is sacred.** DAST and verifiers only hit targets inside the project's declared scope. Tests only target the local vulnerable apps in `tests/targets/`, never the internet.
- **Scanner and target output is untrusted input.** Size limits, no XML external entities, no `eval`, no unsafe deserialisation, escape everything rendered in the UI.
- Never invent UI styles or screens: implement only what is in `docs/ui/`. If a screen is missing, stop and ask for a Claude Design iteration.
- Follow `docs/security.md`. Every PR fills in the security section of the PR template.
- Pin container images by digest. Never use `latest`.
- Never skip, disable or weaken tests to make CI pass.
- Every new tool integration, rule or parser maps its findings to CWE, OWASP Top 10:2025 and a CVSS score.
