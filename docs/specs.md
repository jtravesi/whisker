# Specifications

Status: Draft for review. Features are referenced by ID (`F-xxx`) from `roadmap.md`, issues and PRs.

## 1. Purpose
An open source **aggregator of security tools** for web applications. It runs SAST (code, dependencies, secrets) and DAST (black, gray and white box), unifies all findings in one web dashboard, and supports triage and reporting. Findings are mapped to CWE and OWASP Top 10:2025 and scored with CVSS.

## 2. Users and access
- The web app has **users**, **roles** and **projects**.
- One global role, **Admin**, manages users and instance settings and can see every project.
- Every other user only sees the projects they are a member of, with one role per project (see F-001).
- Self-hosted with Docker on a single host.

## 3. Scan modes
| Mode | Description | Required input |
|---|---|---|
| SAST only | Code analysis + SCA + secrets | Uploaded source code |
| Black box | Unauthenticated DAST | Target URL |
| Gray box | Authenticated DAST | Target URL + credentials / login method |
| White box | Authenticated DAST + SAST, results correlated | Code + URL + credentials |

## 4. Features

### F-001 Users, roles and authentication
- Local user accounts, login, logout, password change, optional MFA.
- User administration from the web UI (Admin only).
- Per-project roles:

| Permission | Manager | Analyst | Viewer |
|---|---|---|---|
| View findings, dashboards, reports | ✓ | ✓ | ✓ |
| Generate and download reports | ✓ | ✓ | ✓ |
| Upload code, launch and cancel scans | ✓ | ✓ | |
| Triage findings (status, comments, CVSS adjustment) | ✓ | ✓ | |
| Edit project, targets, scope, credentials | ✓ | | |
| Manage project members | ✓ | | |
| Archive / delete project | ✓ | | |

- Admin has all permissions on every project. Configurable roles may come after 1.0.

### F-002 Projects
- Create, edit, archive projects. Each project has members, targets (URLs), scope and code sources.
- Scope: allowed hosts/paths for dynamic scans.

### F-003 Code input
- Upload source code through the web UI as an archive (zip, tar.gz). Re-scans require a new upload.
- Future (after 1.0): clone Git repositories, including private ones with encrypted access tokens. The code-source model must allow adding it without redesign.

### F-004 SAST: code analysis
- Opengrep with project-maintained rule packs, plus optional user rule packs.
- Supported stacks for 1.0 (custom rule packs, route extraction for correlation and verification):

| Stack | Frameworks | Reference vulnerable app for tests |
|---|---|---|
| JavaScript / TypeScript | Express / Node.js | OWASP Juice Shop |
| Java | Spring | OWASP WebGoat |
| PHP | Laravel and plain PHP | DVWA |
| Python | Django, Flask, FastAPI | To be selected |

- Stacks are delivered incrementally across versions (order defined in `roadmap.md`). Opengrep's generic analysis runs on any language from the first version.

### F-005 SAST: dependency analysis (SCA)
- Detect vulnerable dependencies from manifests and lockfiles, with CVE, affected and fixed versions, using **Trivy** (filesystem mode).
- The vulnerability database is updated by a separate job with network access and mounted read-only into the scan container, so scans stay offline (SEC-11).

### F-006 SAST: secrets detection
- Detect hard-coded secrets with **Trivy**'s secret scanner; store them redacted. No live validation of secrets against providers.

### F-007 DAST: black box
- Crawl and scan a target URL with ZAP without credentials, inside the declared scope.

### F-008 DAST: gray box (authenticated)
- Scan as an authenticated user, built on ZAP's authentication support. Up to **two test users** per target (the second one enables access control verification, F-015). Supported methods:
  - **Form login**: login URL, field names, username and password.
  - **Static header or cookie**: bearer token, API key or session cookie provided by the user.
  - **Browser-based login**: a headless browser performs the login and the session handling is detected automatically (works for SPAs).
  - **Recorded login script**: multi-step logins recorded and uploaded as a script.
- **TOTP MFA**: the user may store the TOTP seed; the tool generates codes during login.
- **Logged-in / logged-out indicators** (auto-detected or configured) so the scan re-authenticates when the session expires.
- **Login test**: before launching the scan, the user can run a login check from the UI and see whether authentication succeeded.
- Credentials, TOTP seeds and scripts are stored encrypted (security.md SEC-40/41).
- Out of reach for now: SSO flows that require human interaction (push MFA, CAPTCHA).

### F-009 White box and correlation
- Run SAST and authenticated DAST on the same project and link findings that describe the same flaw (code location ↔ HTTP endpoint).
- Correlated findings feed exploitability verification (F-015).

### F-010 Additional tools
- **Nuclei** for known CVEs, exposed panels and misconfigurations, with templates pinned to a reviewed version.
- Targeted verification tools are listed in F-015.

### F-011 Unified findings dashboard
- Global view across projects and per project: counts by severity, OWASP Top 10 category, tool, scan mode, status.
- Findings list with filters (severity, CVSS, CWE, OWASP, tool, category, status, project) and detail view.
- Deduplication across tools and across scans.
- Scans are launched **manually** only (no scheduling in 1.0). Each scan is listed in the project's scan history with mode, tools, status, duration and who launched it. No scan-to-scan comparison view in 1.0; triage still carries over between scans through fingerprints (F-012).

### F-012 Triage
- Statuses: `open`, `confirmed`, `false-positive`, `accepted-risk`, `fixed`.
- Users with triage permission change the status and add comments; CVSS can be adjusted with a mandatory justification.
- Full history of status changes and comments (who, when).
- **Report content is edited here, not in the report file.** Per vulnerability, users with triage permission can edit the title, description, impact, remediation and reproduction steps shown in reports. The tool's original text is kept and can be restored.
- A status change can carry a comment; the **latest status comment** is included in the reports (e.g. the reason for `accepted-risk` or how a fix was verified).
- Triage persists across re-scans of the same finding.
- No assignment or approval workflow for now.

### F-013 Taxonomy and scoring
- Every finding has CWE and OWASP Top 10:2025 category; plus **CAPEC** attack patterns derived from MITRE's CWE↔CAPEC relationships. CAPEC is shown in the finding detail and the technical report, and verifiers record which CAPEC pattern they exercised. ATT&CK is not used.
- **CVSS 3.1 and 4.0** vectors and scores are stored for every finding. Each project chooses which version is shown in the UI and used in reports (default: 4.0).
- Score source: SCA findings take the CVE's published vectors (when only one version exists, the other is derived from a default per CWE and flagged as estimated). Other findings get a default vector per rule or CWE, in both versions.
- Analysts can adjust the vector during triage with a justification (F-012); the original value is kept in the history.

### F-014 Reports
- **Executive report**: summary of vulnerabilities and risk.
- **Technical report**: full detail of each vulnerability.
- Formats: **HTML and PDF** (PDF rendered from the same HTML template). Reports are not edited after generation; all editing happens in triage (F-012).
- Scope: a project, optionally filtered by scan, status, severity or category. Findings marked `false-positive` are excluded by default.
- Customisation: organisation name and logo, configurable per instance and overridable per project.
- The technical report includes, per vulnerability: edited texts from triage, latest status comment, CVSS (version chosen by the project), CWE, CAPEC, OWASP category, location, evidence and verification proof.
- Language: **English or Spanish**, selected per project. Template texts and labels are translated through translation files (more languages can be added). Finding texts come from the tools in English and can be rewritten in triage in the report language.

### F-015 Exploitability verification
- In scope for 1.0. Targeted tools confirm whether a finding is exploitable, run only against the specific endpoint and parameter identified by SAST or DAST, inside scope and with allow-listed, non-destructive options.
- Each verifier relies on a deterministic oracle (e.g. sqlmap confirmation, canary executed in a headless browser, out-of-band callback, known-file read). Verdicts: `exploitable`, `not-reproduced`, `not-verifiable`.
- Proof (requests, responses, tool output, reproduction command) is attached to the vulnerability and included in the technical report.
- Verifiers in scope for 1.0:

| Class | Tool / method | Oracle |
|---|---|---|
| SQL injection | sqlmap, targeted to one endpoint and parameter, DBMS hinted from code | sqlmap confirms injection; only banner / current user extracted as proof |
| XSS (reflected, stored, DOM) | Headless browser (Playwright) with unique canary payload | Canary executes in the browser |
| SSRF, command injection, XXE, blind SSTI | Out-of-band payload | Callback with unique ID received by the self-hosted OOB server (interactsh) |
| Path traversal / LFI | Read a known harmless file | Expected content in response |
| Open redirect | Canary destination | Redirect to canary |
| SSTI | Unique arithmetic expression | Evaluated result in response |
| IDOR / broken access control | Replay user A's request with user B's session (two test users, F-008) | B obtains A's data or performs A's action |
| Time-based variants | Repeated timing probes | Statistically significant delay, never a single sample |

- Nuclei runs as an additional DAST tool for known CVEs, exposures and misconfigurations (F-010).
- Every verifier records the CAPEC pattern it exercised.

### F-016 Web UI
- Designed with Claude Design, implemented from the handoff in `docs/ui/`.

## 5. Non-functional requirements
- No external integrations or notifications in 1.0 (no webhooks, email, Jira). Scan status is visible only in the web UI.
- Everything runs with Docker Compose on a single host. No cloud dependency.
- No deployment-specific data in the repository.
- Security requirements in `security.md`.

