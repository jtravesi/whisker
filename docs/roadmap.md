# Roadmap

Work is organised by versions, from 0.1 to the 1.0 release. Each version lists the features (`F-xxx` in `specs.md`) it delivers.

## Rules
- One GitHub milestone per version (`v0.1`, `v0.2`, ...). Issues reference feature IDs.
- No CI/CD before 1.0. Local `make check` is the quality gate.
- A version is done when all its items meet their acceptance criteria and it is tagged `v0.x.0`. Before tagging, `CHANGELOG.md` gets its section, which is also the text of the GitHub release, and the version the app shows is set in `web/package.json` (F-016). After it, `main` moves to the next one with `-dev`.
- **The web UI is designed with Claude Design from the start (F-016).** The tool must be usable from the browser from 0.1, since code is uploaded there.
- Each version starts with a Claude Design iteration for the screens it adds; the handoff goes to `docs/ui/` before Claude Code implements those screens. Shared design tokens and components are defined in the first iteration and reused afterwards. An iteration may design an area ahead of the versions that implement it, with each element tagged by the version it arrives in (iteration 1d: scans and findings through 1.0).

## Versions
### 0.1 · Foundations and SAST
- [x] Claude Design iteration 1: design tokens (dark and light), layout; screens for login, projects, code upload, scan launch and progress, findings list and detail (F-016). Project members screen designed in iteration 1c
- [x] Repo docs: LICENSE, README, SECURITY.md, PR/issue templates, `.env.example`
- [x] Makefile and Docker Compose
- [x] Go backend skeleton (chi, oapi-codegen, sqlc, migrations), `docs/api/openapi.yaml`, React skeleton
- [x] Claude Design iteration 1b: login states, MFA enrollment, password change, user menu, users admin (F-001, F-016)
- [x] Local auth, Admin bootstrap, sessions, audit log (F-001)
- [x] Claude Design iteration 1c: projects list states, project page, settings, members and dialogs (F-002, F-016)
- [x] Claude Design iteration 1d: scans and findings through 1.0: new scan, scans, scan progress, dashboard, findings, finding detail with triage, CVSS editor, evidence, correlation and verification, report generation (F-004..F-016)
- [x] Projects and per-project roles (F-001, F-002)
- [x] Archive upload and the hardened extractor (F-003, SEC-13)
- [x] Tool job runner via docker-socket-proxy, no-network SAST containers (SEC-10..12); archive extraction is its first sandboxed job (F-003)
- [x] Scan lifecycle (launch, tool jobs, cancel, history API) and Opengrep with the generic rule pack (F-004, F-011 partial)
- [x] Trivy SCA and secrets, offline DB job (F-005, F-006)
- [x] Normalised findings with CWE and OWASP Top 10:2025 mapping (F-013 partial)
- [x] Implement the iteration 1 screens in React

### 0.2 · Triage, scoring and dashboard
- [x] Claude Design: dashboard, triage panel, CVSS editor, scan history (iteration 1d)
- [x] Fingerprints, grouping and deduplication across scans (F-011)
- [x] Filters and search on findings (F-011)
- [x] Triage: statuses, comments, history, editable report texts (F-012)
- [x] Several values in one filter on findings (F-011)
- [x] CVSS 3.1 and 4.0, per-project version, CAPEC (F-013)
- [x] Dashboard: global and per project, scan history (F-011)
- [x] Version of the app next to its name (F-016)

### 0.3 · DAST black box
- [x] Claude Design iteration 1e: targets, scope and authorisation screens
- [x] scope-gateway, scope configuration, authorisation record (SEC-01..03)
- [x] ZAP crawl, passive and active scan (F-007)

### 0.4 · DAST gray box
- [x] Claude Design iteration 1f: test users, login test and gray box scans
- [x] Two test users for each target, with encrypted credentials, and sign-in hosts (F-008)
- [x] Sign-in methods: login page, login request, OAuth 2.0, HTTP authentication, token or cookie, client certificate, and recorded script, with TOTP (F-008)
- [x] Login test (F-008)
- [x] Gray box scans that keep their session (F-008)

### 0.5 · White box and first stack (JavaScript/TypeScript)
- [x] Claude Design: correlated finding view, code ↔ HTTP side by side (iteration 1d)
- [x] Claude Design iteration 1g: white box scans, possible relations, correlated findings in the lists, and the link to the source code
- [x] Rule pack, data flow and route extraction for Express/Node (F-004)
- [ ] White box scans, with the routes of the code given to ZAP (F-009)
- [ ] Correlation SAST ↔ DAST (F-009)
- [ ] Juice Shop benchmark with expected results (F-009)
- [ ] Link to the source code in the web (F-016)

### 0.6 · Verification I
- [x] Claude Design: verification verdicts, evidence and PoC views (iteration 1d)
- [ ] Verifier framework, evidence and PoC (F-015)
- [ ] SQLi (sqlmap), XSS (headless browser), path traversal, open redirect, SSTI
- [ ] Nuclei (F-010), deduplicated with ZAP (F-011)

### 0.7 · Verification II
- [ ] Self-hosted OOB server: SSRF, command injection, XXE, blind SSTI
- [ ] IDOR / broken access control with two users

### 0.8 · Reports
- [x] Claude Design: report generation screen and generated reports list (iteration 1d)
- [ ] Claude Design iteration: report templates (executive and technical)
- [ ] Executive and technical reports, HTML and PDF, English and Spanish, branding (F-014)

### 0.9 · Remaining stacks
- [ ] Java (Spring) + WebGoat, PHP (Laravel, plain PHP) + DVWA, Python (Django, Flask, FastAPI): rule packs, route extraction, benchmarks (F-004, F-009)

### 1.0 · Release
- [ ] Security hardening review against `security.md`
- [ ] CI/CD: tests, image builds, signed images on GHCR, SBOM, dependency updates (SEC-72)
- [ ] Dogfooding scan of the tool itself
- [ ] User documentation: install with Docker, first scan
