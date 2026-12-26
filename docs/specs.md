# Specifications

Features are referenced by ID (`F-xxx`) from `roadmap.md`, issues and PRs.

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
| White box | SAST + DAST, results correlated | Code + URL, and optionally credentials |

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

#### Acceptance criteria
**Accounts**
- No self sign-up. Accounts are created by an Admin from the web UI, or with the `api users create` CLI until the Users screens exist.
- Username: 3–64 characters `[a-z0-9._-]`, unique and case-insensitive. Optional display name. Global role: `admin` or `user` (per-project roles in F-002).
- Accounts are disabled, never deleted, so the audit history stays complete. Disabling an account revokes all its sessions immediately.
- There is always at least one active admin with MFA enabled: an admin cannot disable their own account or remove their own admin role.

**First admin bootstrap (SEC-25)**
- On api start, if no users exist and `BOOTSTRAP_ADMIN_USERNAME` and `BOOTSTRAP_ADMIN_PASSWORD` are set, that admin is created (password policy applies) and the event is audited.
- If users already exist and the variables are still set, they are ignored and a warning asks the operator to remove them.
- If no users exist and the variables are not set, the api starts and logs how to create the first admin with the CLI. There is never a default password.
- The bootstrap admin must enroll MFA at first login.

**Passwords (SEC-20)**
- Hashed with Argon2id. Length 12–128 characters, no composition rules, must differ from the username. An offline breached-password list is not part of 0.1.
- Changing the password requires the current one and revokes the user's other sessions.
- An Admin password reset sets a temporary password that must be changed at the next login, and revokes the user's sessions.

**Login and lockout (SEC-22)**
- Login with username and password, plus a TOTP code when MFA is enabled. The code field is requested after a correct password.
- One generic error for unknown user, wrong password, wrong code, disabled or locked account. The response time does not reveal whether the user exists.
- 5 consecutive failed attempts lock the account for 1 minute; each further failure doubles the lock, up to 60 minutes. A successful login resets the counter. An Admin can unlock the account.
- Sign-in attempts are also rate-limited per client address (10 per minute, IPv6 grouped by /64): over the limit the API answers 429. Failed sign-ins take a fixed minimum time.

**MFA (SEC-21)**
- TOTP (RFC 6238): SHA-1, 6 digits, 30-second step, ±1 step tolerance. Each code is accepted only once (replay protection).
- Enrollment shows a QR code and the manual key; MFA is enabled only after the user confirms a valid code within 10 minutes. The seed is encrypted at rest with `SECRETS_ENCRYPTION_KEY` (SEC-40), required for the api to start, and never returned by the API again.
- Users may disable their own MFA with their password and a current code. Admins cannot disable MFA.
- An admin without MFA, or a user with a temporary password, gets a restricted session that only allows MFA enrollment or password change, and logout, until done.
- Recovery: an Admin resets a user's MFA (the user enrolls again at next login). The `api users reset-mfa` CLI covers a locked-out last admin. No recovery codes in 0.1.

**Sessions and CSRF (SEC-23, SEC-24)**
- Opaque 256-bit random token, stored only as a hash. Cookie with the `__Host-` prefix and `HttpOnly; Secure; SameSite=Lax; Path=/`. A new session is created on every login.
- Idle timeout 30 minutes and absolute timeout 12 hours, configurable through environment variables. Logout deletes the session server-side.
- The web UI must be served over HTTPS (the operator's TLS proxy) or from `localhost`, since the cookie is `Secure`.
- State-changing requests require a session-bound CSRF token header and must not come from another origin (`Origin` and `Sec-Fetch-Site`). The login request is rejected when the browser marks it cross-origin (login CSRF); clients without these headers are not browsers and carry no victim's cookies.

**Audit log (SEC-60, SEC-61)**
- Audited events: login success and failure (the failure reason is visible only to admins), logout, password changed and reset, MFA enrolled, disabled and reset, user created, disabled and enabled, global role changed, account locked and unlocked, bootstrap admin created, and every CLI action.
- Each entry records time, actor user ID, action, target user ID, outcome, request ID and client IP. Never passwords, codes, tokens, or the username typed for an account that does not exist.
- The audit log is append-only for the application and kept indefinitely (no automatic purge, no export in 0.1). Admins read it through the API and the Audit log screen.

**API**
- Self-service: current user, change password, enroll and disable MFA, logout.
- Admin: list, create, change role or display name, disable and enable, reset password, reset MFA, unlock. Changing a user's role, disabling the account, resetting the password and resetting MFA sign the user out everywhere.
- Deny by default: every endpoint requires an authenticated, unrestricted session unless the API contract marks it public (health, login). Roles are checked server-side (SEC-30).
- Every endpoint has authorization tests, including non-admin and IDOR cases (SEC-32).

**Out of scope for 0.1:** SSO/OIDC, recovery codes, breached-password list, listing or remotely revoking sessions, email.

### F-002 Projects
- Create, edit, archive and delete projects. Each project has members with a per-project role (F-001), settings, targets and code sources.
- A target is a running web application, with its own scope: the hosts and paths dynamic scans may reach.

#### Acceptance criteria
**Projects**
- Any active user can create a project and becomes its first Manager. An Admin creating a project chooses its first Manager: themselves (the default) or another active user.
- Name: 3–64 characters `[a-z0-9-]`, unique and case-insensitive across all projects, archived ones included. A Manager can rename the project. The name of a deleted project can be reused.
- Description: optional plain text, up to 500 characters.
- Settings, chosen at creation and editable by a Manager: report language (`en` or `es`, default `en`) and the CVSS version shown (`4.0` or `3.1`, default `4.0`).
- Targets, scope, credentials and the authorisation record arrive with DAST (0.3, 0.4). Code sources arrive with F-003.

**Visibility (SEC-30, SEC-31)**
- Users see only the projects they are members of. Admins see every project, members or not.
- A project the caller cannot see answers 404, the same as a project that does not exist.
- The projects list shows each project's name, description, member count and the caller's role (Admin for an admin who is not a member). A search box filters the list by name or description.
- **Last scan** is the project's newest scan, whatever its status, with its date and mode; "No scans yet" when it has none. **Open findings** counts the project's open vulnerabilities (F-011) rated Critical, High, Medium or Low in its CVSS version; those rated None are not counted. It shows "No findings" until a scan has finished. The API returns both with each project, computed only for projects the caller may see (F-004).

**Members**
- A Manager adds any active user as Manager, Analyst or Viewer, changes a member's role and removes members. Each user has one role per project. Membership never changes a user's global role.
- To add members, a Manager searches active users by username or display name (at least 2 characters, at most 10 results, only username and display name returned).
- A project always keeps at least one Manager: the last Manager cannot be removed or given another role.
- Roles are checked on every request, so a role change or removal takes effect on the member's next request without signing them out.
- A disabled user keeps their memberships, which are shown as disabled, but cannot be added to a project. If every Manager of a project is disabled, an Admin assigns a new one.

**Archive and delete**
- A Manager archives a project. An archived project is read-only: no edits, member changes, uploads or scans. Its findings can still be viewed, and reports can still be generated and downloaded. A Manager restores it to active.
- Archived projects are hidden from the projects list by default, and a filter shows them.
- Only an archived project can be deleted, by a Manager or an Admin, after typing the project name to confirm. Deletion permanently removes the project, its members and all its data (uploaded code, scans, findings, reports, stored files). The audit log entries about the project are kept and record its ID and name.

**Audit log (SEC-60, SEC-61)**
- Audited events: project created, edited (names of the changed fields), archived, restored and deleted; member added, role changed and removed. Each entry records the project ID and, for member events, the target user ID.
- Admins read these entries in the Audit log screen, like the F-001 events.

**API**
- Projects: list visible projects (with an archived filter), create, get, edit, archive, restore, delete.
- Members: list, add, change role, remove, plus the user search used to add members.
- Every project-scoped endpoint and query checks the caller's role in that project server-side, deny by default (SEC-30, SEC-31). Authorisation tests cover each role, non-members, admins, archived projects and IDOR cases (SEC-32).

**Out of scope for 0.1:** targets, scope and credentials (0.3, 0.4), a per-project audit view for Managers, members leaving a project on their own, ownership transfer, configurable roles.

#### Acceptance criteria (0.3): targets, scope and authorisation
**Targets**
- A project has up to 50 targets. Managers and admins add, edit and delete them; Analysts and Viewers read them. In an archived project they are read-only.
- Name: 1–64 characters, unique in the project, ignoring case. Start URL: `http` or `https`, without credentials or fragment, and inside the target's own scope.
- Maximum requests per second: 1 to 50, 10 by default.
- Accept invalid certificates: off by default. When it is off, whisker does not connect to a host whose certificate is not valid.
- A target used by a queued or running scan cannot be deleted. Deleting one also deletes its authorisations and address approvals; its scans and findings are kept, with the target's name.

**Scope**
- **Allowed hosts**: 1 to 20, each a host name or IP address with its port. They are exact, with no wildcards: a subdomain is another host. The start URL's host and port are always one of them.
- **Allowed paths**: up to 50, for all the hosts. With none, every path is allowed.
- **Excluded paths**: up to 50, for all the hosts. An excluded path always wins over an allowed one.
- A path covers itself and everything below it, in whole segments: `/admin` covers `/admin/users` but not `/administrator`. The query string is not part of it. Allowed paths distinguish upper and lower case; excluded ones do not.

**Authorisation (SEC-03)**
- Before the first scan of a target, a Manager or an admin records that testing it is authorised, by confirming the scope shown. The record keeps who, when, the scope and an optional reference of up to 200 characters. It is never changed: recording it again adds another one.
- Widening the scope ends the authorisation until it is recorded again, even if the change is later undone. Widening is adding a host, a port or a path to those allowed, removing the last allowed path, or removing an excluded path. Any change that lets a scan reach something it could not reach before counts.
- Narrowing the scope, or changing the name, the start URL within the scope, the speed or the certificate option, does not end it.
- The request says which scope the person saw. If it has changed since, it is refused with 409.

**Private addresses (SEC-02)**
- A host is private when it is, or its name resolves to, an address that is not public: private and shared ranges, and IPv6 unique local addresses. If it has several addresses, all count.
- Saving a target with a private host asks the admins to approve it. Only an admin can approve or refuse it. An approval is for one host and port with one address, in one target: another target, another port, or the same name with another private address, needs its own. A refusal can carry a reason of up to 200 characters, shown on the target.
- Loopback, link-local, multicast, reserved and unspecified addresses, cloud metadata services and whisker's own networks can never be approved, however the address is written (for example, IPv4 inside IPv6). A target with one is refused. The only exception is this computer, below.
- A host that does not resolve can be saved, with a warning. If whisker cannot look up names, nothing is saved and the person can try again. Every host is checked again when a scan starts and on every connection (F-007).
- A Manager sees that a host is private and whether it is approved. Only admins see the address a name resolves to, so targets cannot be used to map the internal network.
- Admins see the pending and approved addresses of all projects on one screen. They can revoke an approval, which cancels the queued and running scans of that target. After a refusal or a revocation, a Manager can ask again.
- When an admin saves a target and some of its addresses are waiting for approval, whisker shows them and offers to approve them there, after a confirmation. If the admin does not confirm, they stay waiting. The audit log records the request and the approval as usual.

**This computer: `localhost` (SEC-02)**
- `localhost`, names ending in `.localhost`, `127.0.0.1` and `::1`, written as such, mean the computer where whisker runs, never whisker's own containers. The screens call it "this computer".
- It is private: an admin approves it like any other private address, for one host and port in one target. The approval is for this computer, whatever its address is.
- The port where whisker itself is published on this computer can never be approved. A target with it is refused.
- Any other name that resolves to a loopback address, and any other loopback address, is still refused.
- Scans connect to the address that Docker gives to the computer, and the application receives the host as it was written.
- An application that only listens on `127.0.0.1` may not be reachable from containers. If a scan cannot connect to this computer, the error says so, and that the application must listen on other addresses too.

**Audit log (SEC-60, SEC-61)**
- Audited events: target added, edited (names of the changed fields) and deleted; authorisation recorded, and ended by a wider scope; private address requested, approved, refused and revoked.

**API**
- Targets: list, get, add, edit and delete, record an authorisation, read the authorisations, and ask again for a private address. `viewer` to read, `manager` to change.
- Private addresses: list, approve, refuse and revoke, for admins only.
- Authorisation tests cover each role, non-members, admins, archived projects and other projects' IDs (SEC-32).

**Out of scope for 0.3:** login and test users (F-008, 0.4), wildcards, address ranges, paths for a single host, importing OpenAPI files, proving ownership of a target, notifying admins outside the app.

### F-003 Code input
- Upload source code through the web UI as an archive (zip, tar.gz). Re-scans require a new upload.
- Future (after 1.0): clone Git repositories, including private ones with encrypted access tokens. The code-source model must allow adding it without redesign.

#### Acceptance criteria
**Upload (SEC-13)**
- A Manager or Analyst uploads source code to an active project as a `.zip` or `.tar.gz` (`.tgz`) archive, from the New scan screen (F-016). Viewers cannot upload, and nobody can upload to an archived project.
- Default limits, configurable through environment variables: archive up to 500 MB, extracted content up to 2 GB, at most 100,000 files, paths up to 1,024 bytes and 64 directory levels.
- The archive is streamed to storage. An upload over the size limit is refused while it is being received and nothing of it is kept. The format is recognised from the file's content, not from its name or declared type.
- Each upload records the project, original file name, size, SHA-256, who uploaded it and when, and a status: `uploaded`, `extracting`, `ready` or `rejected`.

**Safe extraction (SEC-13, SEC-10, SEC-11)**
- Archives are extracted before their first scan in a short-lived sandboxed container (no network, read-only root filesystem, unprivileged, CPU, memory and time limits), never in the api.
- The whole archive is rejected when an entry has an absolute path, a `..` component, a NUL or control character in its name, or a name that appears twice; when it holds encrypted entries; when it is corrupt; or when it exceeds a limit.
- Symbolic links, hard links and special files (devices, FIFOs, sockets) are skipped and counted, never created. Ownership and setuid/setgid bits are ignored: files are written read-only for everyone and without the executable bit.
- Archives nested inside the upload are kept as files, not extracted. Uploaded code is never executed.
- A rejected upload shows one of these reasons: too large, too many files, unsupported or corrupt archive, unsafe paths. Its files are deleted. Details go to the server log only (SEC-53).
- Scan tools receive the extracted code read-only.

**Scans and retention (SEC-43)**
- Each scan uses one ready upload. A re-scan needs a new upload. Uploads that no scan has used within 24 hours are deleted.
- The archive and its extracted files are deleted a configurable number of days (default 30) after the last scan that used them finishes. Findings, the code snippets stored with them, triage and reports are kept. A scan whose code was deleted says so.
- A Manager can delete all of a project's uploaded code at any time, from the project's Scans tab, except uploads that a running scan is using. Deleting a project deletes its uploads.

**Audit log (SEC-60, SEC-61)**
- Audited events: code uploaded (file name, size, SHA-256), upload rejected (reason), and code deleted (by a Manager, or by retention). Each entry records the project ID. File contents are never logged.

**API**
- Upload an archive, get an upload's status, list a project's uploads, see how much code the project keeps (archives, total size, retention days and the archive size limit), and delete a project's uploaded code. Uploads are project-scoped: `analyst` to upload, `viewer` to read, `manager` to delete (SEC-30, SEC-31).

**Out of scope for 0.1:** Git repositories (SEC-14), other archive formats (`.tar`, `.tar.bz2`, `.tar.xz`, `.7z`, `.rar`), single-file uploads, browsing uploaded code in the UI.

### F-004 SAST: code analysis
- Opengrep with project-maintained rule packs, plus optional user rule packs (after 0.1).
- Supported stacks for 1.0 (custom rule packs, route extraction for correlation and verification):

| Stack | Frameworks | Reference vulnerable app for tests |
|---|---|---|
| JavaScript / TypeScript | Express / Node.js | OWASP Juice Shop |
| Java | Spring | OWASP WebGoat |
| PHP | Laravel and plain PHP | DVWA |
| Python | Django, Flask, FastAPI | To be selected |

- Stacks are delivered incrementally across versions (order defined in `roadmap.md`). Opengrep's generic analysis runs on any language from the first version.

#### Acceptance criteria (0.1)
F-004 in 0.1 also delivers the scan lifecycle that every tool uses (F-011 partial).

**Launching scans (F-011 partial, SEC-30, SEC-31)**
- A Manager or Analyst launches a SAST-only scan on an active project, choosing one of the project's uploads and the tools to run. In 0.1 the tools are Opengrep, then Trivy SCA and secrets when F-005 and F-006 land. Viewers cannot launch scans, and nobody can launch a scan on an archived project.
- An upload is used by one scan only: a re-scan needs a new upload (F-003). Launching is refused for an upload that is rejected, whose code was deleted, or that another scan already uses.
- A scan launched on an upload that is still being extracted waits for it. If the extraction rejects the archive, the scan fails with the reason "upload rejected".
- Each scan records a sequential number within its project, the mode, the tools, the upload, who launched it, when it was created, started and finished, and a status: `queued`, `running`, `done`, `failed` or `cancelled`.

**Tool jobs (SEC-10, SEC-11)**
- Each tool of a scan runs as its own sandboxed job, with a status (`queued`, `running`, `done`, `failed` or `cancelled`) and, when it fails, a short reason: timeout, out of memory, tool error or output too large. Details go to the server log only (SEC-53). Jobs that had not finished when their scan was cancelled, and the jobs of a scan whose upload was rejected, are `cancelled`.
- Jobs run oldest first, with a configurable number at once. Failures of Docker or of the socket proxy are retried and do not fail the job. A job interrupted by a worker restart is picked up again.
- A scan is `done` when all its jobs are done. It is `failed` when its upload was rejected or any of its jobs failed; findings from the jobs that finished are kept and shown.
- A Manager or Analyst cancels a queued or running scan. Its running jobs are stopped and the scan is `cancelled`; findings from jobs that had already finished are kept.

**Retention (SEC-43)**
- This completes the F-003 rules that depend on scans: an upload used by a scan is not purged as unused, its code is deleted the configured number of days after the scan finishes, and a Manager cannot delete code that a queued or running scan uses: deleting a project's code keeps that code and says how many uploads were kept.

**Opengrep (SEC-10, SEC-11, SEC-15, SEC-70, SEC-74)**
- Opengrep runs from an image built by the project: the release binary is pinned by version and SHA-256 and its Cosign signature is verified at build time, and the base image is pinned by digest. The project's rules are part of the image, so the rules version follows the whisker version.
- Opengrep runs in the sandbox with no network and the extracted code mounted read-only. It never downloads rules, sends telemetry or checks for updates.
- Default limits, configurable through environment variables: 30 minutes per job, 2 GB of memory, 2 CPUs, a per-file timeout, and files over 1 MB skipped.
- The uploaded code does not decide what is scanned: ignore files (`.semgrepignore`, `.gitignore`) and inline suppression comments (`nosemgrep`) are not honoured. Version control, dependency and virtual environment folders (`.git`, `node_modules`, `bower_components`, `vendor`, `venv`, `.venv`, `site-packages`) and minified files are not scanned; dependencies are covered by SCA (F-005).
- The analysis runs on any language: rules for languages that are not in the code simply do not match. Files Opengrep skips or fails to parse do not fail the job; the job records how many files were scanned, skipped and had errors.
- Opengrep's output is untrusted and size-capped; over the cap, the job fails with the reason "output too large". Raw output is not stored, only the normalised findings.

**Generic rule pack**
- About 20 to 30 rules written by the project (AGPL-3.0), in `rules/generic/`, for JavaScript/TypeScript, Python, Java, PHP and Go. They cover high-value weaknesses: SQL injection by string building (CWE-89), OS command injection (CWE-78), code injection and `eval` (CWE-94, CWE-95), path traversal (CWE-22), unsafe deserialisation (CWE-502), XML parsers open to external entities (CWE-611), TLS certificate checks disabled (CWE-295), weak hashing of passwords and weak ciphers or ECB mode (CWE-327, CWE-328), insecure randomness for security values (CWE-338), open redirect (CWE-601), and cookies without the Secure or HttpOnly flag (CWE-614, CWE-1004).
- Every rule carries this metadata:
  - `cwe`: one or more CWE IDs;
  - `owasp`: the OWASP Top 10:2025 category, consistent with the CWE through MITRE view 1450;
  - `vuln_class`: the kind of vulnerability (for example `sqli`, `cmdi`, `path-traversal`), used to choose a verifier in F-015;
  - `sink_type`: the kind of dangerous call (for example `sql-query`, `os-command`, `file-path`);
  - `verifier`: the planned F-015 verifier, or `none`;
  - `confidence`: `high`, `medium` or `low`, how likely a match is a real vulnerability. `high` for explicit insecure settings or values from an unambiguous request source; `medium` when the dangerous call is certain but the value may not be attacker-controlled; `low` when the weakness depends on context the rule cannot see or needs another flaw. The value belongs to the rule, so all its findings share it (criteria in `rules/README.md`);
  - default CVSS 3.1 and 4.0 vectors (F-013).
- Every rule has tests: annotated code it must match and code it must not match. `make check` validates the rules, runs their tests, and fails on any rule with missing or invalid metadata or an invalid CVSS vector.
- Third-party rule sets are not included. The `opengrep-rules` and `semgrep-rules` collections carry the Commons Clause, which is not compatible with an open source project.

**Findings (F-013 partial)**
- Each Opengrep result becomes a finding with the tool and its version, the rule ID, a title and description, the rule's CWE, OWASP category, confidence and CVSS 3.1 and 4.0 vectors and scores, and the location: the file path relative to the code root, start and end line and column, and a code snippet capped in lines and bytes.
- The severity shown is the qualitative rating of the CVSS score in the version the project displays (F-002 setting).
- A result whose path is absolute, contains `..` or lies outside the code root is dropped and logged.
- Snippets are stored as plain text and always escaped when displayed (SEC-16).
- The finding also keeps up to 5 lines of code before and 5 after the matched ones, each cut at 400 bytes. They are read inside the scan job, only from regular files under the code root. They are not part of what identifies a vulnerability (F-011).
- A line around with a secret that the same scan found is not kept, whichever tool ends first (SEC-42). The lines around are not shown until the scan ends. If the secrets tool was not chosen, failed or was cancelled, no secret is known and no line is hidden.
- The lines around are an extra: when they cannot be read or do not fit in the job's time, memory or output limits, the finding is stored without them. Findings of earlier versions have none.

**Audit log (SEC-60, SEC-61)**
- Audited events: scan launched (scan ID and number, mode, tools, upload ID) and scan cancelled. Each entry records the project ID and who did it.

**Findings screens**
- The project opens on its **Findings** tab, which lists its open vulnerabilities, most severe first, 50 per page. A scan selector shows what one scan found instead, and the URL keeps the choice (`?scan=<id>`) (0.2, F-011; in 0.1 the tab listed the findings of one scan). A newer scan still running is announced above the table. A failed or cancelled scan says where the findings of the tools that did not finish come from.
- A finding's page shows its severity, status, confidence, tool and rule, the scans it was first and last seen in, both CVSS versions (the project's first), its CWE IDs and OWASP category, the location with the stored snippet and the lines around it (only the matched ones are highlighted), its occurrences, and the tool's description as plain text.

**API**
- Scans: launch, list a project's scans (newest first), get a scan with its jobs and each job's finding count, and cancel. Project-scoped: `analyst` to launch and cancel, `viewer` to read (SEC-30, SEC-31).
- Findings: they are read as vulnerabilities, see F-011. They replace the 0.1 endpoints that listed a scan's findings and returned one.

**Out of scope for 0.1:** user rule packs; stack-specific rule packs and route extraction (0.5, 0.9); fingerprints, deduplication and triage (0.2); search and filters on findings (0.2); CAPEC (0.2); scheduled scans and scan comparison (F-011).

#### Acceptance criteria (0.5): Express rules, data flow and routes
**Rules for JavaScript and TypeScript**
- A second rule pack, `rules/express/`, for applications made with Express on Node.js. It follows a value from the request (`query`, `body`, `params`, headers, cookies and uploaded files) to a dangerous call, instead of looking only at the call.
- It covers at least: SQL injection (CWE-89), NoSQL injection (CWE-74), command injection (CWE-78), code injection (CWE-95), path traversal (CWE-22), open redirect (CWE-601), SSRF (CWE-918), XXE (CWE-611), reflected XSS (CWE-79) and template injection (CWE-94). NoSQL and template injection have more exact CWE IDs (943 and 1336), but view 1450 does not place them in the OWASP Top 10:2025 (F-013), so the rules use the closest ones that it does.
- They follow the same rules as the generic ones: metadata, CVSS vectors and tests with code that they must and must not match. The tests include a value that is made safe before the call, such as a query with parameters or a number.
- Both packs run in every scan with Opengrep. When a rule of each finds the same class of flaw (`vuln_class`) in the same lines, it is one vulnerability, and the Express finding is the one shown. A vulnerability that a generic rule found, in this or an earlier version, keeps its status, texts and history: it is recognised by the generic rule and its code (F-011).

**Data flow**
- The value is followed within a file, also through its functions, and from one file to another. A file that Opengrep leaves out of the analysis between files is still analysed on its own.
- Following values is an extra, apart from the generic rules. If it does not finish, for lack of time or memory, the job is `done` with the rest of its findings, and the scan page says so. That scan fixes no vulnerability in the JavaScript and TypeScript files, because what is missing may still be there.
- The finding keeps the path of the value: where it enters (source), up to 20 steps, and the dangerous call (sink), each with its file, line and code. They have the limits of snippets, and hide the same secrets (SEC-42). They are not part of what identifies a vulnerability.
- When it can be read from the code, the finding also keeps the parameter: its name and whether it comes from the query, the body, the path, a header or a cookie. For `req.query.q` it is `q`, in the query.
- Known limit, documented for users: a value that is stored first and used in another request is not followed.

**Routes**
- The Opengrep job also lists the routes that the code declares. It only reads the code: it never runs it nor installs its packages (SEC-11, SEC-13).
- Each route has its method, its path with its parameters (`/users/:id`), the place where it is declared, the code that handles it, and the names of the parameters that this code reads.
- It understands routes declared on the application or on a router, `route()`, several paths at once, routers mounted under a prefix in the same or another file, and handlers that are written in place, imported, returned by a function, or wrapped by another.
- A route whose path is not a fixed text, or whose handler is not in the uploaded code, is kept as not resolved, with its place. So is one whose router is not used anywhere in the code, because its path may need a prefix. At most 5,000 routes are kept in each scan, with the total.
- The routes keep the order in which Express looks at them. A route that answers every method is `ALL`. A function that answers what is under a path, given to `use()`, is a route too, `USE`, and so is a router of a package under a path. Other functions given to `use()`, which only let the request go on, are not.
- Reading the routes is an extra too: it has its own limits of time and size, and the scan page says if part of the code was not read. Code without JavaScript or TypeScript says nothing about routes.
- The path of a route, and the parameters named in it, are hidden when the same scan found a secret in the lines where the path is written (SEC-42). The list appears once the scan has looked for secrets.
- The routes are untrusted, like every result of a tool (SEC-15).

**Out of scope for 0.5:** other frameworks for Node.js (NestJS, Fastify, Koa, Next.js), routes that a library generates while the application runs, rules for the browser's code, a separate treatment for tests and example code, and Java, PHP and Python (0.9).

### F-005 SAST: dependency analysis (SCA)
- Detect vulnerable dependencies from manifests and lockfiles, with CVE, affected and fixed versions, using **Trivy** (filesystem mode).
- The vulnerability database is updated by a separate job with network access and mounted read-only into the scan container, so scans stay offline (SEC-11).

#### Acceptance criteria (0.1)
F-005 and F-006 are two tools of a scan, `trivy-sca` and `trivy-secrets`. Each runs as its own job under the F-004 rules for tool jobs, retention, audit and permissions, and can be chosen or left out separately. New scan selects every available tool by default.

**Trivy image and sandbox (both tools; SEC-10, SEC-11, SEC-15, SEC-70, SEC-74)**
- Trivy runs from an image built by the project on the official one, which is pinned by digest to a vetted release (0.72.0 or later, which has the fixes for its known path traversal flaws). Its Cosign signature is verified at build time against the exact identity of Trivy's release workflow.
- Jobs run in the F-004 sandbox: no network, extracted code and database mounted read-only. Trivy needs a writable temporary directory, so its jobs also get a small `tmpfs` at `/tmp` (size-capped, `noexec`, `nosuid`, `nodev`). The Docker proxy allows only that `tmpfs` and that read-only database mount in addition to what it allows today.
- Trivy never checks for updates or sends telemetry, and only the scanner of the job is enabled (no misconfiguration or licence scanning).
- The uploaded code does not decide what is scanned: `trivy.yaml`, `.trivyignore` and `trivy-secret.yaml` files and inline `trivy:ignore` comments in it are not honoured.
- Default limits, configurable through environment variables: 15 minutes per job, 2 GB of memory, 2 CPUs and an output cap. Trivy's output is untrusted: over the cap, the job fails with the reason "output too large". Raw output is not stored.

**Vulnerability database**
- A separate service downloads the database when the stack starts and then when a new one is published (checked every 6 hours by default). It is the only part of SAST with a route to the internet. It has no access to the uploaded code, PostgreSQL or the Docker socket, and it is not started by the worker.
- The source is configurable, so an instance can use its own mirror.
- A new database replaces the current one only once it is complete, and never changes under a running job. A failed download keeps the current one and is retried. The disk needs room for two databases (about 2 GB each).
- Until the first download finishes, launching a scan with `trivy-sca` is refused (`tool_unavailable`) and New scan shows the tool as unavailable, with the reason. `trivy-secrets` does not need the database.
- New scan shows the date of the database. An old database does not block scans. Each `trivy-sca` job records the date of the database it used.

**Dependency findings**
- Vulnerabilities are looked up for the lockfiles and manifests Trivy reads with exact versions (for example `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `requirements.txt` with `==`, `pom.xml`, `composer.lock`, `go.mod`). Development dependencies are included. Known limits, documented for users: a manifest without exact versions and no lockfile gives no results, Maven dependencies that need the network to be resolved are missed, and a lockfile Trivy cannot parse is left out without an error.
- The job records how many lockfiles and manifests it read, and the scan page shows it. It is `done` when there are none.
- One finding per vulnerability, package, installed version and manifest. It carries: the vulnerability ID (the CVE, or the advisory's ID when there is no CVE), package, installed version, fixed versions if any, ecosystem, and the manifest's path. From 0.2 the vulnerabilities of one package are shown as one (F-011).
- CWE: the ones published for the vulnerability, or CWE-1395 (dependency on a vulnerable third-party component) when there are none. OWASP category: always A03:2025 Software Supply Chain Failures, the category of CWE-1395, because the weakness to fix is the dependency.
- Confidence is `high`: the installed version is in the affected range. It does not say that the project uses the vulnerable code.
- CVSS vectors come from NVD, then GitHub, then Red Hat, the first that has one, separately for each version. A CVSS 3.0 vector, common in older CVEs, is stored as 3.1 (the base metrics are the same), scored as 3.1 and not flagged as estimated. An invalid vector counts as missing. Scores are calculated from the vector, never taken from the output. Missing versions follow F-013.

### F-006 SAST: secrets detection
- Detect hard-coded secrets with **Trivy**'s secret scanner; store them redacted. No live validation of secrets against providers.

#### Acceptance criteria (0.1)
The Trivy image, sandbox and limits are those of F-005.

- **The secret never leaves the job's output (SEC-41, SEC-42).** A finding stores the kind of secret, the file and the lines. It stores neither the value, nor any part of it, nor the text of the line: Trivy masks only the secrets it recognises, so another secret on the same line would be kept in clear. The finding's page shows a fixed mask as the match. Trivy's output is never written to logs, not even on errors.
- Trivy's built-in rules are used. Its default exclusions of test, example and documentation paths are turned off, because real credentials are often left there. The dependency and version control folders that F-004 leaves out are not scanned.
- Each rule maps to a CWE, an OWASP category consistent with it through view 1450, a confidence and default CVSS 3.1 and 4.0 vectors, in a table under `taxonomy/`: private keys to CWE-321 (A04:2025), other credentials to CWE-798 (A07:2025). Confidence is `high` for formats that identify the provider and `medium` for generic patterns. A test fails if a built-in rule of the pinned Trivy version is not in the table; at run time, a rule that is not in it is dropped and logged.
- One finding per rule and position. A result whose path is absolute, contains `..` or lies outside the code root is dropped and logged.
- Trivy does not report how many files it scanned or skipped, so the job shows no file counts.

**Findings screens (both tools)**
- Findings have a category: `sast`, `sca` or `secrets`. The table shows it next to the tool, with the package and version as the location of a dependency.
- The finding's page has the location panel of its category, as designed in iteration 1d: package, installed and fixed versions, ecosystem, vulnerability ID and manifest for dependencies ("No fixed version yet" when there is none); file, line, kind of secret and mask for secrets.

**Out of scope for 0.1:** SBOM, licences, container images and misconfigurations; reachability; user secret rules; secrets in Git history.

### F-007 DAST: black box
- Crawl and scan a target URL with ZAP without credentials, inside the declared scope.

#### Acceptance criteria (0.3)
Targets, their scope and their authorisation are in F-002.

**Launching**
- A Manager or Analyst launches a black box scan on one target of an active project. It needs no upload. Its only tool in 0.3 is ZAP.
- Whoever launches it chooses the intensity, Passive unless they change it:
  - **Passive** crawls the target and analyses its responses. It sends no attacks, and only `GET`, `HEAD` and `OPTIONS` requests.
  - **Full** adds the active scan, which sends attacks and may change data in the target. It can also submit forms while crawling. The screen says so, and launching needs a confirmation that data in the target can change.
- Launching is refused, with the reason, when the target has no valid authorisation or has a private address that is not approved, and when it is no longer the version that the person launching it saw.
- The scan keeps a copy of the target's name, start URL, scope, speed and certificate option, and which authorisation it used. Later changes to the target do not affect it.

**Scope enforcement (SEC-01, SEC-02, SEC-11)**
- All traffic of the scan goes through the `scope-gateway`. ZAP's container has no other route: not to the internet, the local network, nor whisker's other services. ZAP is given the same scope, but the gateway does not rely on it.
- The gateway checks the host, port and path of every request, inside HTTPS too, and the method in a passive scan. It denies by default: with no scope, or one it cannot read, nothing gets through.
- Paths are compared after decoding them and resolving `.` and `..`. A request that could be read in two ways is blocked.
- The gateway resolves names itself, checks the address, and connects to that same address, so a name that changes during the scan cannot lead elsewhere. A redirect is a new request, checked like any other.
- It enforces the target's requests per second, for all that whisker sends to it at the same time, and checks its certificates. ZAP cannot change either.
- Only HTTP and HTTPS get through. WebSocket and other protocols are blocked.
- A scan can only use its own scope, also when scans of several projects run at once. When it ends or is cancelled, its access ends.
- Blocked requests are recorded with the scan, grouped by method, URL without its query string, and reason, with a count. At most 1,000 groups are kept, and the total is always exact. They do not make the scan fail.

**ZAP (SEC-04, SEC-10, SEC-15, SEC-70)**
- ZAP runs from an image built from the official one, pinned by digest, that keeps only the add-ons whisker uses. It never updates itself, downloads add-ons or sends telemetry.
- It crawls links and forms, and uses a headless browser for pages built with JavaScript.
- Only an allow-list of its rules runs, kept in the repository. It leaves out rules that could cause a denial of service or that need an external server.
- Default limits, configurable through environment variables: 30 minutes of crawling, 4 hours per job, 4 GB of memory, 2 CPUs and an output cap. ZAP's output is untrusted; raw output is not stored.
- The scan page shows the phase (crawling, passive scan, active scan) while it runs, and the URLs found, the requests sent and the requests blocked. A passive scan has no active phase.

**How it ends**
- The job fails with one of the reasons of F-004, or with one of these: the target cannot be reached, its certificate is not valid, or its address is not allowed. The last one happens when a name now resolves to an address without approval; if it can be approved, the admins are asked.
- When the start URL, or the page it redirects to, only answers with errors (4xx or 5xx), the scan goes on, because other pages can work. Its page and the findings lists warn that it may have missed flaws, with the status code.
- When it reaches the time limit, the job fails with the reason "timeout", but the findings ZAP had until then are kept and the page says they are partial. This is the exception to F-004, where a failed job keeps none.
- Cancelling stops the traffic within 10 seconds. A cancelled job keeps no findings.
- A job interrupted by a worker restart starts again from the beginning, if its target's address approvals are still valid.

**Findings (F-013)**
- Findings have the category `dast` and an HTTP location: method, URL, parameter if any, and the request and response that show the issue.
- Each ZAP rule on the allow-list has a CWE, an OWASP Top 10:2025 category consistent with it through view 1450, and default CVSS 3.1 and 4.0 vectors, in a table under `taxonomy/`. `make check` fails if one is missing. A result of any other rule is dropped and logged. Rules that only inform, such as "Modern Web Application", are left out.
- Confidence is the one ZAP gives each result: `high`, `medium` or `low`. Results it marks as false positives are dropped.
- A result whose URL is outside the scan's scope is dropped and logged.
- The request and the response are stored as text, up to 16 KiB each, and marked when they are cut. Binary content is not stored, only its type and size. The values of the `Cookie`, `Set-Cookie`, `Authorization` and `Proxy-Authorization` headers are masked; cookie names and attributes are kept.
- They are always shown as plain text, never as a page or as links (SEC-16).

**The same vulnerability (F-011)**

| Kind of rule | Same vulnerability when these match |
|---|---|
| Passive | target, rule, host and port, and parameter (for example, the header or cookie name) |
| Active | target, rule, host and port, method, path and parameter |

- So a header missing on 40 pages is one vulnerability, which lists the URLs affected. At most 500 are kept per scan, with the total.
- In the path, segments that are numbers or UUIDs count as equal: `/orders/1` and `/orders/2` are the same.
- A vulnerability becomes `fixed` when a later scan of the same target no longer finds it, if its ZAP job finished, ran that rule, and could see at least one of the URLs affected. An answer of 401, 403, 406, 407, 408, 429, 451 or 5xx does not count: the target refused whisker or failed, so the vulnerability can still be there. Neither does the answer to a `HEAD` or `OPTIONS` request. So one that is solved by refusing access to its page stays `open` until a person marks it as `fixed`. A passive scan never fixes what only the active scan can find.
- A scan only changes vulnerabilities of its own target. Those of a deleted target keep their status until someone changes it.
- A vulnerability is **new** when the newest finished scan of its target is the first that found it. Nothing is new in a target's first finished scan. For the SAST categories, "new" now refers to the project's newest finished SAST scan, so scans of one mode do not hide what is new in the other.
- Known limits, documented for users: a passive issue marked as a false positive or accepted risk covers the pages found later on that host, and moving a page to another path gives a new vulnerability.

**Screens**
- New scan lets the user choose between SAST only and Black box.
- The scan page shows the target, the intensity, the scope used and the blocked requests.
- The findings lists show the URL as the location, and the search finds text in it. Category offers DAST and Tool offers ZAP.
- The lists of scans show the target and gain the Mode filter, which takes one or more values.
- Dashboard and Overview gain "Open by scan mode": SAST only and Black box, in vulnerabilities, only modes that have any. Each count links to the findings of its categories.

**Audit log (SEC-60)**
- The scan launched event also records the target, the intensity and the authorisation used.

**API**
- Launching takes the mode; for black box, the target and the intensity. `analyst` to launch and cancel, `viewer` to read. The blocked requests of a scan are a list of their own, by pages.
- A target of another project answers 404 (SEC-31, SEC-32).

**Tests (SEC-05)**
- Integration tests scan a local vulnerable app, never the internet. They check that the gateway blocks another host, port and path, a redirect out of the scope, an encoded path, a private address without approval, and a name whose address changes.

**Out of scope for 0.3:** authenticated scans (0.4), Nuclei (0.6), verification (0.6), out-of-band tests (0.7), choosing individual ZAP rules, importing OpenAPI files, WebSocket, client certificates, reaching targets through a proxy, scheduled scans.

### F-008 DAST: gray box (authenticated)
- Scan a target signed in as a test user, with ZAP, inside the declared scope. A target has up to **two test users**; the second one also enables access control verification (F-015).

#### Acceptance criteria (0.4)
Targets, their scope and their authorisation are in F-002. What a gray box scan shares with a black box one is in F-007 and is not repeated here.

**Test users**
- A target has up to two test users. Each has a name of 1–64 characters, unique in the target ignoring case, one sign-in method with its settings, and its credentials.
- Managers and admins add, edit and delete them. Analysts and Viewers see their name, method and last login test, when a pasted token or the certificate ends, and which scan is using them; only Managers and admins see the rest of the settings. In an archived project they are read-only.
- The screen asks for accounts made for testing, never those of a real person.
- Credentials are write-only (SEC-40, SEC-41): passwords, TOTP seeds, client secrets, the values of headers and cookies, those that the steps of a login page type, private keys of certificates, and recorded scripts. They are stored encrypted, and nobody can read them again: the screen only says which ones are set, by whom and when. Replacing one means typing it again.
- Any value written in the body of a login request, besides the marks, is not a credential: Managers and admins can read it. The mark of the password is required, so that nobody writes the password there.
- Changing the method, an address or host that receives the credentials, the steps, the body or a recorded script asks for the credentials again, so that saved ones cannot be sent somewhere new. Removing one of the hosts that receive a certificate or a token does not. Except in a login page or a recorded script, they are also asked for again when the target's start URL is no longer HTTPS.
- A test user that a queued or running scan uses cannot be edited, deleted or tested: a login test could end the session of the scan, or use its one-time code. A cancelled scan uses it for a few seconds more, until it stops. Deleting it deletes its credentials at once; its scans keep its name.

**Sign-in methods**

| Method | For | Settings |
|---|---|---|
| Login page | Forms, single-page applications, user name and password on separate pages, and single sign-on | Page URL, user name and password. A headless browser finds the fields by itself |
| Login request | APIs and forms that answer with a cookie or a token | URL, form or JSON body with marks for the user name, password and code, an optional page to open first (for its hidden fields), and, for a token, where it is in the answer and which header sends it |
| OAuth 2.0 | APIs with a token endpoint | Token URL, grant (client credentials or password), client ID and secret, scopes, and how the client identifies itself |
| HTTP authentication | Basic, Digest and NTLM | User name, password and, for NTLM, an optional domain |
| Token or cookie | Anything a person has to sign in to: CAPTCHA, SMS or email codes, push approval, passkeys | Up to 10 headers or cookies, and the allowed hosts that receive them: by default, only the start URL's host |
| Client certificate | Applications where the certificate alone signs in (mutual TLS) | The certificate, as below |
| Recorded script | Logins that the others cannot do | A Zest script recorded with ZAP's browser extension, up to 1 MB, with marks for the user name, password and code |

- In **Login page**, when the fields are not found, the person can set up to 20 steps: click, type the user name, the password, the code or another value, press Enter, or wait. Each one finds its element with a CSS selector or an XPath.
- **TOTP**: the Login page, Login request and Recorded script methods can have a seed, as text or as an `otpauth://` address. SHA-1, SHA-256 and SHA-512, 6 or 8 digits, and periods of 30 or 60 seconds. A code is never used twice: whisker waits for the next one.
- **Client certificate**: any method can also have one, for applications that ask for it besides the login.
  - It is a PKCS#12 file (`.p12`, `.pfx`), with its password if it has one, or a PEM file with the certificate and its private key, up to 100 KB. A file that cannot be opened, or that has no private key, is refused with the reason. So is a PEM file whose key has a password: a `.p12` is the way then.
  - The password only opens the file and is not stored. Files are opened in a process apart, with 5 seconds at most (SEC-15).
  - The person chooses which allowed hosts and sign-in hosts receive it: by default, only the start URL's host.
  - The gateway presents it, never ZAP: the key does not reach ZAP's container.
  - The screen shows who it was issued to, who issued it and when it expires. It warns 30 days before that. With an expired one, neither a login test nor a scan can start.
- A **recorded script** can only drive the browser. One with any other kind of statement, such as running another script or writing a file, is refused with the name of the statement. It is stored without its comments and without what whisker does not know, such as settings of the browser. The pages it opens are in the scope or on a sign-in host.
- A login page, login request or token URL is in the target's scope or on one of its sign-in hosts.
- The token that Login request or OAuth 2.0 gets is sent to the allowed hosts that the target had when the credentials were typed, and only over HTTPS if the start URL was HTTPS. A host added later gets it once all of them are typed again.
- **whisker signs in, not ZAP**, and tries once each time: what fails is not repeated by itself, except to renew a session during a scan, with the limits below.

**Sign-in hosts**
- For logins on another host, such as a company's single sign-on, a target has up to 10 sign-in hosts: exact names or addresses with their port, none of which is also an allowed host.
- Scans talk to them only to sign in. They are never crawled or attacked, and results about them are dropped.
- They are part of the scope that is authorised: adding one ends the authorisation (SEC-03), unless it was an allowed host until then. Private addresses need an admin's approval, as for any host (SEC-02).
- An approval to sign in is not one to test: a sign-in host that becomes an allowed one needs a new approval, and a scan launched while the host was allowed cannot use it.
- Black box scans do not use them. One that waits for approval does not stop these scans. Revoking its approval cancels the gray box scans, which need it, and those launched while it was an allowed host.
- The gateway caps the requests to them: 300 in any 5 minutes, enough to sign in again during a long scan but not to crawl them. Over the cap they are blocked, and recorded like the others.
- The screen says that some providers refuse automated browsers, and that Token or cookie is then the way in.

**Knowing that the session works**
- By default whisker looks for a page whose answer changes with the session. The person can set it instead: a URL in the scope and an exact text, case sensitive, that is only there when signed in, or only when signed out.
- It is checked both with and without the session. A check that says the same in both is not valid.
- whisker never opens a link to sign out while it looks for that page.

**Login test**
- A Manager or Analyst starts it from the target's page or from New scan. It needs a valid authorisation and approved private addresses, like a scan, and goes through the gateway with the same scope.
- It takes 3 minutes at most. One runs at a time in the instance, besides the scans, and the others wait. It can be cancelled.
- It ends as:
  - **Passed**: it signed in and the check says so.
  - **Not confirmed**: it did what was asked, but no page tells whether it is signed in. The person has to set the check.
  - **Failed**, with the step it reached and why: page not reached, field not found, credentials refused, code refused, certificate refused, a CAPTCHA or another step that needs a person, a host out of the scope (with its name, to add it as a sign-in host), no session found, or timeout. It also fails if a host has a private address that nobody approved, which the admins are then asked for, or if whisker could not run it.
- Except when it passes, Managers and Analysts can see a picture of the last page. It is size-limited, made again by whisker as a PNG, and deleted with the next test or when the test user changes. The page can show the user name; it is never taken while a field shows the password as text.
- The result of the last test is kept, with who ran it and when. Any change to the test user, or to the target's start URL or hosts, leaves it as "not tested". So does cancelling it, and that change, the end of the authorisation or a revoked address cancel one that waits or runs.
- If whisker stops in the middle of a test, it ends as failed. It is not repeated by itself, because each one is an attempt to sign in.
- The test records which requests other than `GET`, `HEAD` and `OPTIONS` were needed to sign in: method, host and path. Managers and Analysts can see them.

**Launching**
- A Manager or Analyst launches a gray box scan on one target, with one of its test users and the intensity, Passive unless they change it. To cover both users, they launch two scans. If someone changes the test user meanwhile, the launch is refused and Full has to be confirmed again, because it can be another account now.
- It is refused, with the reason, in the same cases as a black box scan, and when the last login test of that user is not "passed", its certificate has expired, its credentials cannot be read with the current key, or they would go somewhere other than where they were typed for.
- The scan keeps the requests that the login test needed, as they were when it was launched. A login test cannot start while a scan uses its test user, so a scan never has to wait for one.
- **Passive** sends no attacks. It only sends `GET`, `HEAD` and `OPTIONS` requests, plus those the login test recorded, compared like the paths in F-007, and never one whose headers or address ask the server for another method.
- **Full** needs a confirmation that says that it acts as the test user: it can change or delete whatever that account can, and even the account itself. It suggests excluding the pages that change the password or delete the account.
- Requests used to sign in are not attacked, so that the account is not locked. Black box scans cover them.

**During the scan**
- It signs in before crawling. If that fails, the job fails with "could not sign in" and why, and keeps no findings. It never goes on without a session.
- If the certificate expired or the key changed while the scan waited, it fails in the same way without sending any request.
- It does not follow links to sign out. The usual ones are recognised, and a request that ends the session each time is not sent again. Others go in the excluded paths.
- **It keeps the session alive in every phase**, crawling with the browser included:
  - When it knows when the session or its token expires, it renews it before that.
  - It checks the session every 15 seconds while there are requests, once a minute if there are none, and whenever an answer looks signed out: a 401, a redirect to the login, or the text of the check.
  - When the session is lost, it stops sending requests, signs in again, and repeats those that were answered without a session.
  - An application can lose the session and answer as if nothing had happened. The requests until something shows it cannot be repeated: that is the time without a session that the scan and its findings tell, counted since the session was last seen to work.
  - Some applications keep the session in the browser's storage, as most single-page ones do. The browser that crawls gets what the login left there. This takes the Login page or Recorded script methods: with the others, that browser may see what a visitor sees, although its requests carry the session. The form of the test user and New scan warn about it for Login request, OAuth 2.0 and Token or cookie.
- It stops with "session lost" after 3 failed attempts to sign in in a row, or when the session is lost within a minute of signing in 5 times in a row. There is no other limit to the number of renewals.
- With Token or cookie it cannot renew the session, so it stops the first time it is lost. When whisker can read the expiry date, it shows it, and warns before launching if it comes before the job's time limit. It warns in the same way about a client certificate.
- When it stops with "session lost", the findings until then are kept and marked as partial, as with a timeout.
- The scan page shows the test user, the method, whether it is signed in, when that was last checked and how many times the session was renewed. If some requests could not be repeated with a session, it says for how long it was lost and that some pages may have been tested without one. A finding whose request was sent in that time says so too.
- The scan keeps the name of the test user and the method, never its credentials.

**Findings**
- A finding is the same vulnerability whichever user finds it, or none (F-011). Its page says who found it, in any scan: without signing in, or the names of the test users.
- A test user has there the name it has now. Once deleted, it keeps the one of its last scan.
- It becomes `fixed` only when nobody finds it any more: for each access that found it (no session, or one test user), the newest scan with that access that could tell no longer does. The rest of the rule is in F-007. A scan that was some time without a session cannot tell, so it fixes nothing. If one of those test users was deleted, a person has to mark it.
- "New" compares each scan with the earlier ones of the same target and access. Nothing is new in the first. So a vulnerability that only test users found is new when a scan without signing in finds it. The scans of a deleted test user make nothing new.
- Besides the headers that F-007 masks, whisker hides what it knows of the test user in everything it stores of a scan or a login test: requests, responses, evidence, parameters and URLs, blocked ones included.
  - It hides the credentials, the codes it generated and the session's cookies and tokens, wherever they are, also when they are encoded for a URL, JSON, HTML or Base64. The user name is not hidden.
  - The program that signs in, inside the job's container, does so before it writes anything and before texts are cut, so that a value cut in half does not show. Only that program knows the session. The worker hides the credentials again, because it does not trust what the container writes.
  - A credential of fewer than 6 characters is only hidden where it is the whole value of a field, header or parameter. The screen recommends longer ones.
- Known limit, documented for users: other secrets that the application itself returns, such as another person's token, or a new one of the test user that is not in a cookie, a header or JSON, are not recognised and can be read in the finding.

**Credentials (SEC-40, SEC-41, SEC-44)**
- They are used only by the worker, when a scan or a login test starts: the api encrypts them, and then only checks that the key still opens them. Certificates go to the gateway and the rest to the program that signs in, only for that job, and never in the settings, command line, labels or logs of a container. Errors never contain them.
- Without `SECRETS_ENCRYPTION_KEY` no test user can be saved. If the key changes, they have to be typed again, and whisker says so.

**Screens**
- The target's page has its test users, with their last login test, and its sign-in hosts.
- New scan offers Gray box: target, test user with its last login test, and intensity.
- The findings lists gain a filter by mode. Those of a project also gain "Found as", a column and a filter: without signing in, or the name of a test user. "Open by scan mode" on the Dashboard and Overview gains Gray box, and each count opens the findings of its mode. A vulnerability found in both modes counts in both.
- Mode and "Found as" take one or more values, like the other filters of F-011. Test users of several targets with the same name are one value.

**Audit log (SEC-60)**
- Audited events: test user added, edited (names of the changed fields) and deleted, login test started, and login test finished, with its result (or cancelled). The scan launched event also records the test user.

**API**
- Test users: list, get, add, edit and delete; `viewer` to read, `manager` to change. Login test: start, read and cancel; `analyst`. No answer ever contains a credential.
- Authorisation tests cover each role, non-members, admins, archived projects and other projects' IDs (SEC-32).

**Tests (SEC-05)**
- Integration tests sign in to a local vulnerable app with each method, with and without TOTP, and with a sign-in host apart. They check that a session that expires every minute is kept in each phase, that a wrong password fails without scanning, that sign-in hosts are never crawled or attacked, and that no credential reaches the API, the findings, the logs or the containers' settings.

**Out of scope for 0.4:** solving CAPTCHAs, codes by SMS or email, push approval and passkeys (Token or cookie is the way in), certificates kept in a smart card or another device, both users in one scan, comparing what each user can reach (F-015, 0.6), scans of source code and application together (F-009, 0.5), and saving credentials outside whisker.

### F-009 White box and correlation
- Run SAST and DAST together on the same application, and turn the findings that describe the same flaw (code location ↔ HTTP endpoint) into one vulnerability.
- Correlated findings feed exploitability verification (F-015).

#### Acceptance criteria (0.5)
**Launching**
- A Manager or Analyst launches a white box scan with an upload (F-003), a target and its intensity (F-007) and, optionally, one of the target's test users (F-008). Without a test user, ZAP scans as in black box; with one, as in gray box.
- Opengrep and ZAP always run, because correlation needs both. Dependencies and secrets are chosen, and are on by default.
- Everything that refuses a SAST, black box or gray box scan refuses this one too, with the same reasons and confirmations.
- **Passive** sends no attacks, so ZAP can find almost none of the flaws that are correlated: only some open redirects. The screen says so and suggests Full. Passive is still the default, as in the other modes.
- The screen says that the code must be the version that runs in the target. whisker cannot check it.
- A scan with a test user does not attack the requests used to sign in (F-008), so a flaw in the login can only be correlated in a scan without one. The documentation for users says so.

**How it runs**
- ZAP starts when Opengrep ends and, if it was chosen, the secrets scan too: a route may have a secret in its path, and it is not sent. The other tools wait for nobody. Correlation is the last step, when they have all finished.
- If Opengrep fails, ZAP still runs, without routes. If either of the two gives no findings to compare because it failed, there is no correlation, and the scan says why. With partial findings (F-007, F-008), whisker correlates those it has.
- The other findings are kept in every case. Cancelling the scan cancels the correlation.
- Correlation only compares the findings of its own scan. It never links the results of separate scans, because whisker cannot know whether they are of the same version.

**Routes for ZAP (SEC-01)**
- ZAP receives the routes of the code (F-004), so that it also tests pages that nothing links to. This adds to its crawl and does not replace it.
- They go through the `scope-gateway`, like all its traffic. Those outside the scope are not sent. Neither are those that sign out or, with a test user, those used to sign in.
- **Passive** only requests `GET` routes. **Full** requests every route, with the parameters that the code reads. The screen says that routes that nothing links to are requested too, and that some applications change data even with `GET`.
- The values are harmless ones, chosen by whisker: `1` for the parameters in the path. At most 1,000 routes are sent.
- The scan page says how many routes the code has, how many were resolved, and how many ZAP received. For the others, it says why.

**When two findings are the same flaw**

| What is compared | In the code | In ZAP |
|---|---|---|
| Class | the rule's `vuln_class` | the class of the ZAP rule, in `taxonomy/` |
| Route | the route whose code receives the value, whatever file has the dangerous call | method and path of the request |
| Parameter | the one of the data flow | the one attacked |

- The three must match. Then the findings are **correlated**. A CWE in common is never enough.
- Only flaws that both sides can find are compared in 0.5: SQL injection, command injection, code injection, path traversal, open redirect, XXE, reflected XSS and template injection. whisker's ZAP rules do not look for NoSQL injection or SSRF, so those stay in the code until verification (F-015).
- A request belongs to the route that Express would choose for it: in the order of the code, and with its parameters (`/users/:id` is `/users/7`). If the application is published under a prefix, the path of the target's start URL is tried as the prefix.
- When class and route match, but the parameter is not known or is another one, they are a **possible relation**. They stay as two vulnerabilities. Each page links to the other and says that they can be the same flaw. It changes nothing else, and the next white box scan of that target works it out again.
- A finding of one side only stays as it is. It is not less real: ZAP may not have reached the page, or the flaw may not be in the code. The screens never suggest otherwise.

**One vulnerability (F-011, F-012)**
- Correlated findings become one vulnerability, with its code locations and its URLs. If a value reaches several dangerous calls, or the same code answers several URLs, all of them are in it.
- Its confidence is `high`, because two independent tools agree. Each finding keeps its own. The CVSS score does not change for being correlated: it is the higher one of its two sides, unless a person adjusted it. It is still not proof: verification (F-015) is.
- If both already existed, they are joined and nothing is lost: occurrences, comments and history of both are kept, and the history says that they were joined, by which scan and why. Links to either of them keep working.
  - Status: if they had the same one, it stays. If one was `confirmed`, it is `confirmed`. Otherwise it is `open`, so that a flaw that a second tool sees is not hidden by an earlier decision.
  - Edited texts and an adjusted CVSS vector are kept. If both had one, the newest is used and the other stays in the history.
- Once joined, it stays as one, also in later scans of any mode that find only one side.
- It becomes `fixed` only when no side finds it any more. Each side follows its own rules: those of SAST for its code, and those of F-007 and F-008 for its URLs. Its page says which side is still found, and in which scan each was last seen.
- It is new only if no earlier scan had found either side.

**Screens**
- New scan offers White box. The scan page shows the correlation as one more step, with how many vulnerabilities were correlated and how many possible relations there are.
- The page of a correlated vulnerability shows code and HTTP together, the route and the parameter that link them, and the data flow. Findings of code show their data flow too, and those of HTTP their path template.
- The findings lists mark the correlated ones, and gain a filter for them. Category and Tool find them by either side.
- "Open by scan mode" on the Dashboard and Overview, and the filters by mode, gain White box. A vulnerability counts in every mode that found it.
- "Found as" (F-008) covers the HTTP side of white box scans too.

**Data, API and audit log**
- Correlation is stored in one transaction. If a worker restarts, it is repeated with the same result.
- Launching takes the mode, the upload, the target, the intensity, the test user and the tools. `analyst` to launch and cancel, `viewer` to read. An upload, target or test user of another project answers 404 (SEC-31, SEC-32).
- The routes of a scan are a list of their own, by pages, for `viewer`. They are deleted with the scan's code (SEC-43).
- The scan launched event records the upload, the target, the intensity, the authorisation and the test user (SEC-60).

**Tests (SEC-05)**
- Integration tests scan `tests/targets/express`, a small Node.js application, with its code. They check a correlated flaw, one with the dangerous call in another file, a possible relation, two flaws of the same class in one route that must not be joined, and a route outside the scope that is never requested.

**Out of scope for 0.5:** separating by hand a vulnerability that was joined, correlating separate scans, correlating what is not in a route (cookies, headers, configuration) or runs in the browser (DOM XSS), correlating vulnerable dependencies, and importing OpenAPI files.

#### Acceptance criteria (0.5): Juice Shop benchmark
It measures whether whisker finds what it should in a real vulnerable application. It is what decides that 0.5 is finished.

- `make benchmark` scans OWASP Juice Shop with the real tools: its code, and the application running in an isolated network. The version is fixed: the image by digest and the code by checksum. Neither is in the repository: they are downloaded the first time. Their settings are in `tests/targets/juice-shop/`, and nothing outside the computer is scanned (SEC-05).
- It is not part of `make check`, because it takes much longer and needs to download. It runs before each release, and in every PR that changes rules, routes or correlation.
- It makes two Full white box scans, one without a test user and one with one.
- The expected results are in a file of the repository. Each entry has the class, the route, the parameter, the place in the code, and who must find it: the code, ZAP, or both correlated. They come from the flaws that Juice Shop marks in its own code and from a review by hand.
- They include at least these:

| Flaw | Route and parameter | Code | ZAP | Correlated |
|---|---|---|---|---|
| SQL injection | `POST /rest/user/login`, `email` | yes | yes | yes |
| SQL injection | `GET /rest/products/search`, `q` | yes | yes | yes |
| NoSQL injection | `PATCH /rest/products/reviews`, `id` | yes | | |
| NoSQL injection | `POST /rest/products/reviews`, `id` | yes | | |
| NoSQL injection | `GET /rest/products/:id/reviews`, `id` | yes | | |
| NoSQL injection | `GET /rest/track-order/:id`, `id` | yes | | |
| Open redirect | `GET /redirect`, `to` | yes | | |
| SSRF | `POST /profile/image/url`, `imageUrl` | yes | | |
| Code injection | `POST /b2b/v2/orders` | yes | | |
| XXE | `POST /file-upload` | yes | | |

- An empty cell means that it is not required, not that it cannot be found. When the first results of ZAP with the routes are known, the entries that it finds in a stable way are added as required. An entry is never removed or relaxed without explaining why in its PR.
- It passes when:
  - every required entry is found;
  - at least 90 % of the routes that `server.ts` handles with code of its own are resolved;
  - no correlated vulnerability is false;
  - at most 1 in 5 findings of the Express rules is false, reviewed by hand and noted in the file. The example code of `data/static/codefixes` and the tests are not counted.
- Its output lists what is missing, what is new and not reviewed, and the time of each tool.
- Known limit, documented for users: Juice Shop has more than 100 challenges, and many depend on the logic of the application, on access control or on guessing. No tool of 0.5 finds those. Access control arrives with verification (0.7).

### F-010 Additional tools
- **Nuclei** for known CVEs, exposed panels and misconfigurations, with templates pinned to a reviewed version.
- Targeted verification tools are listed in F-015.

### F-011 Unified findings dashboard
- Global view across projects and per project: counts by severity, OWASP Top 10 category, tool, scan mode, status.
- Findings list with filters (severity, CVSS, CWE, OWASP, tool, category, status, project) and detail view.
- Deduplication across tools and across scans.
- Scans are launched **manually** only (no scheduling in 1.0). Each scan is listed in the project's scan history with mode, tools, status, duration and who launched it. No scan-to-scan comparison view in 1.0; triage still carries over between scans through fingerprints (F-012).

#### Acceptance criteria (0.2): vulnerabilities
A **finding** is what one tool reported in one scan. A **vulnerability** is the issue users see and triage: it belongs to a project and gathers the findings that describe the same issue, across scans. Findings are never changed or merged; they are the vulnerability's occurrences.

**What is the same vulnerability**
- Each finding gets a fingerprint from its category and the fields below. Findings of a project with the same fingerprint belong to one vulnerability. Line numbers are never part of it, so code that only moves within its file stays the same vulnerability.

| Category | Same vulnerability when these match |
|---|---|
| SAST | rule, file, matched code (ignoring whitespace) and its position among identical matches in the file |
| SCA | ecosystem, package, installed version and manifest: all the CVEs and advisories of that package are one vulnerability |
| Secrets | kind of secret, file and its position among the secrets of that kind in the file |

- When everything in an archive is inside one top-level folder, that folder is not part of the file's path in the fingerprint: `shop-main/src/a.js` and `shop-1.2/src/a.js` are the same file.
- A secret's fingerprint never uses its value, not even hashed (SEC-41, SEC-42).
- Fingerprints carry the version of the method that made them, so a later method can recompute them without losing triage.
- Known limits, documented for users: a renamed file, edited code or an upgrade to another vulnerable version gives a new vulnerability; removing one of several identical matches in a file can move the triage of the next one to its place; a secret replaced by another of the same kind in the same place stays the same vulnerability; a lockfile Trivy cannot read looks the same as a deleted one, so its vulnerabilities become `fixed` until a scan reads it again.

**What a vulnerability shows**
- Its data comes from the newest scan that found it. Title, description, severity and CVSS are those of its finding with the highest score in the project's CVSS version; CWE IDs are those of all its findings.
- A dependency lists every CVE or advisory, highest score first, each with its own score and fixed version.
- The scans it was first and last seen in, and its occurrences: tool, scan and location, newest first.

**Across scans**
- A vulnerability is created `open`. The 0.2 grouping work brings `open` and `fixed`; the other statuses arrive with triage (F-012).
- An `open` or `confirmed` vulnerability that a newer scan no longer finds becomes `fixed` automatically. This needs the tool that found it to have finished in that scan: a failed, cancelled or unselected tool fixes nothing. Neither does a scan for vulnerabilities in files the tool reported as skipped or with errors.
- A `fixed` vulnerability that a newer scan finds again goes back to the status it had before, or to `open` if a person had marked it fixed.
- `false-positive` and `accepted-risk` stay as they are, found or not. A dependency in one of them goes back to `open` when a scan finds a CVE or advisory it did not have, so a new one is never hidden by an old decision.
- Automatic changes are recorded in the vulnerability's history with the scan that caused them, not a user.
- Results arrive in scan order: a project's scans take turns per tool, so a tool does not start on a scan while an older scan of the project is still waiting for it or running it. Different projects never wait for each other.
- A vulnerability is **new** when the newest finished scan is the first that found it. Nothing is marked new in a project's first finished scan. From 0.3, this is per target for DAST and per project for SAST (F-007).

**Where it shows**
- The Findings tab lists the project's vulnerabilities, `open` and `confirmed` by default, most severe first, 50 per page. Choosing a scan (`?scan=<id>`) lists the vulnerabilities found in it, whatever their status. This replaces the 0.1 list of one scan's findings.
- The projects list's Open findings counts `open` and `confirmed` vulnerabilities rated Critical to Low, instead of the newest scan's findings.
- A scan and its jobs keep counting findings as the tools reported them.

**Data and API**
- Findings are grouped in the same transaction that stores them: a cancelled job creates or changes no vulnerability.
- Findings stored by 0.1 are grouped when upgrading, in scan order and with the same rules. The top-level folder of their archives was not recorded, so it stays in their paths. Nor were the files a tool skipped or failed on, so a 0.1 scan with any fixes nothing: the next scan settles it.
- List a project's vulnerabilities and get one with its occurrences, for `viewer` and above. A vulnerability of another project answers 404 (SEC-31, SEC-32).

**Out of scope for this item:** filters and search (next 0.2 item); manual merging or splitting; matching between different tools, because the 0.2 tools do not report the same issues: code with HTTP is correlation (F-009, 0.5) and ZAP with Nuclei arrives with Nuclei (0.6).

#### Acceptance criteria (0.2): filters and search
They work on vulnerabilities, in a project's Findings tab and on a new **Findings** page in the sidebar that covers every project the caller can see.

**Filters**
- Severity, Status, Category, Tool, CWE and OWASP take one or more values: a vulnerability matches a filter with any of them, and must match every filter. For example, Category "SAST, Secrets" with Severity "Critical, High" lists what is SAST or a secret, and also critical or high. CVSS, Scan and Project take one value. They compare what the list shows for it:

| Filter | Matches |
|---|---|
| Severity | one of these severities, in the project's CVSS version, None included |
| CVSS | its score in that version: 9.0–10, 7.0–8.9, 4.0–6.9 or 0.1–3.9 |
| Status | one of these statuses. `open` and `confirmed` by default |
| Category, Tool | one of these categories (SAST, SCA, Secrets), found by one of these tools |
| CWE | it has at least one of these CWE IDs |
| OWASP | one of these Top 10:2025 categories |
| Scan | the scan found it |
| New in latest scan | it is new, as defined above |

- A filter with several values opens a list of checkboxes, usable with the keyboard alone. The table follows each change without closing the list. "All" clears the checkboxes, and no checkbox means no filter, in Status too.
- The closed filter names what is chosen: "All", "SAST", "SAST, Secrets", or "3 selected" when the names do not fit.
- Choosing a scan shows every status, as it does today, unless the user has also chosen one.
- The lists offer only what exists: the tools, categories and statuses of the installed version (DAST arrives with 0.3, the other statuses with triage), and the CWE IDs of the vulnerabilities the caller can see on that page.

**Search**
- One box finds text in the title, the file path, the rule ID, the package and any of its CVE or advisory IDs. It ignores case, matches any part of the text, and treats every character literally (`%` and `_` too). At most 200 characters.
- It does not search code snippets or descriptions.
- It combines with the filters.

**Results**
- Most severe first, 50 per page. Changing a filter or the search goes back to the first page.
- Above the table, a summary counts the vulnerabilities of each severity, None included. It follows the search and every filter except Severity, so it shows what the other severities hold.
- With no match, the page says so and offers to clear the filters.
- The URL keeps the search, the filters and the page, so a filtered list can be reloaded or shared. The link back from a vulnerability returns to it. A value in the URL that is not valid is ignored, and the valid ones of the same filter still apply. Links made before filters took several values keep working.

**Findings page (all projects)**
- It lists the vulnerabilities of every project the caller is a member of, or of every project for an admin, with a Project column and filter. Archived projects are left out, unless the Project filter names one.
- Each vulnerability is rated, filtered and sorted in its own project's CVSS version, which is shown next to the score when it is not the same for all the listed projects.
- Scan numbers belong to a project, so the Scan filter needs a project chosen first. "New" refers to each project's newest finished scan.

**API**
- The list of a project's vulnerabilities takes the filters and the search, and returns the severity counts and the CWE IDs to offer. A second list covers all the projects the caller can see, with the project of each vulnerability.
- Access is applied in the query itself: totals, counts and CWE IDs never include a project the caller cannot see (SEC-30, SEC-31). A project or scan the caller cannot see answers 404, the same as one that does not exist.
- A filter with several values is sent as a list, with no more values than the filter offers, or 50 for CWE. Filters with invalid values are refused with 400. Search text is always a query parameter, never part of the SQL. Both lists have authorisation tests with other projects' IDs (SEC-32).
- A list with 20,000 vulnerabilities answers in under a second.

**Out of scope for this item:** several projects, scans or CVSS ranges at once, excluding a value, saved filters, sorting by other columns, export (reports, 0.8), filters by verification (0.6), and the dashboard and global Scans page (last 0.2 item).

#### Acceptance criteria (0.2): dashboard and scan history
Three screens: the **Dashboard** in the sidebar, for every project the caller can see; the **Overview** tab of a project, first in the tabs, with the same figures for that project; and the **Scans** page in the sidebar, with the scans of all those projects.

**What they cover**
- The Dashboard and the Scans page cover the projects the caller is a member of, or every project for an admin. Archived projects are left out. The Scans page shows one when its Project filter names it, and an archived project keeps its Overview.
- The Dashboard is the home page after sign-in, for every role. A project still opens on its Findings tab.

**Figures**
- They count vulnerabilities, not findings, as they are now. **Open** here means `open` and `confirmed`, as in the projects list.

| Block | Counts |
|---|---|
| Open vulnerabilities by severity | open ones of each severity, None included |
| Open vulnerabilities by OWASP Top 10:2025 | open ones of each category, highest count first, only categories that have any |
| Open by tool | open ones each tool found, highest count first, only tools that have any |
| By triage status | all vulnerabilities in each status, the five statuses always shown |

- Each vulnerability is rated in its own project's CVSS version, with its adjusted score if it has one (F-013).
- A vulnerability without an OWASP category counts in the other blocks but not in the OWASP one.
- Every count is a link to the Findings page, or to the project's Findings tab from Overview, with the filter that lists exactly those vulnerabilities. The list always has as many as the count said, unless the data changed in between.
- Bars are never the only way to read a figure: each has its name and its number as text.

**Recent scans and projects**
- Recent scans lists the 5 newest scans, whatever their status, with the columns of the Scans page. Overview leaves out the Project column. "All scans" opens the Scans page, or the project's Scans tab.
- The Dashboard also lists the 5 projects with the newest scans, with the columns of the projects list: last scan, open findings, members and the caller's role. Projects without scans come last, by name. "All projects" opens the projects list.

**Scans page and filters**
- The Scans page lists scans newest first, 50 per page, with the project of each one. Scans are launched from a project, so it has no New scan button.
- Filters: Status, Mode and Launched by, on the Scans page and in a project's Scans tab, and Project on the Scans page. Status and Mode take one or more values, the others take one. A scan must match every filter.
- Launched by offers only people who launched a scan the caller can see there.
- As in the findings lists, the URL keeps the filters and the page, a value that is not valid is ignored, changing a filter goes back to the first page, and a list with no match offers to clear the filters.

**States**
- While no scan of the projects covered has finished, the Dashboard and Overview show "Nothing to show yet" instead of the blocks. If a scan is queued or running, Recent scans is still shown.
- A project with finished scans and no vulnerabilities shows its counts at zero.
- While a scan listed is queued or running, the screens refresh on their own, like a project's Scans tab.

**API**
- Get the figures of all visible projects or of one project, and list the scans of all visible projects. The list of a project's scans takes the new filters. All are for `viewer` and above.
- Access is applied in the query itself: figures, totals and the people offered in Launched by never include a project the caller cannot see (SEC-30, SEC-31). A project the caller cannot see answers 404, the same as one that does not exist. Invalid filters are refused with 400.
- Authorisation tests cover each role, non-members, admins and other projects' IDs (SEC-32).
- The figures of 20,000 vulnerabilities are returned in under a second.

**Out of scope for this item:** figures and filters by scan mode (0.3, when there is more than one mode), trends over time, choosing dates, comparing scans, customising the dashboard, exporting it (reports, 0.8).

### F-012 Triage
- Statuses: `open`, `confirmed`, `false-positive`, `accepted-risk`, `fixed`.
- Users with triage permission change the status and add comments; CVSS can be adjusted with a mandatory justification.
- Full history of status changes and comments (who, when).
- **Report content is edited here, not in the report file.** Per vulnerability, users with triage permission can edit the title, description, impact, remediation and reproduction steps shown in reports. The tool's original text is kept and can be restored.
- A status change can carry a comment; the **latest status comment** is included in the reports (e.g. the reason for `accepted-risk` or how a fix was verified).
- Triage persists across re-scans of the same finding.
- No assignment or approval workflow for now.

#### Acceptance criteria (0.2)
Triage works on vulnerabilities (F-011), on the finding's page.

**Who**
- Managers, Analysts and admins triage. Viewers read everything, history included, and see no form. Nobody triages in an archived project.

**Status**
- A person can move a vulnerability from any status to any other: `open`, `confirmed`, `false-positive`, `accepted-risk` or `fixed`. The change can carry a comment, which is optional.
- What scans do with each status is defined in F-011 ("Across scans"). This work completes it: a `confirmed` vulnerability that is no longer found becomes `fixed` and goes back to `confirmed` if it returns; one that a person marked `fixed` goes back to `open`; `false-positive` and `accepted-risk` stay, except for a dependency with a CVE or advisory it did not have.
- If the status has changed since the page was loaded, by a scan or another person, the change is refused with 409. The page then shows the current status and keeps the comment being written.
- The Findings lists and the projects list's Open findings count `open` and `confirmed` by default, and the Status filter offers every status.

**Comments**
- Saving a comment without changing the status adds it to the history. A comment is plain text of up to 2,000 characters, and cannot be edited or deleted.
- The **status comment**, the one reports include, is the latest comment written since the vulnerability got its current status. A new status without a comment has none, so a report never shows the reason of an earlier decision.

**Report texts**
- Title, description, impact, remediation and reproduction steps are edited together on the finding's page. Title: one line, 1–200 characters. The others: plain text of up to 10,000 characters each.
- The tools give the title and description. Impact, remediation and reproduction steps start empty until someone writes them.
- An edited title is the vulnerability's title everywhere: its page, the lists and the search. The search also finds the tool's title.
- Each edited text says who edited it last and can be restored, after confirming, to the tool's text, or to empty when the tool gives none. A later scan never changes an edited text; one that is not edited follows the newest scan.
- If someone else has edited the texts since they were loaded, saving is refused with 409 and keeps what was written on screen.

**History**
- Newest first: when it was first found, each status change (by a person, or by whisker with the scan that caused it), comments, and which texts were edited or restored. People appear with their name, disabled users included.
- Replaced texts are kept in the history's data. The page shows that a text was edited, by whom and when, not its earlier versions.
- History entries are never changed or deleted, except with their project.

**Data and API**
- The change, its history entry and its audit entry are saved in one transaction.
- Audited events: status changed (from and to), comment added, texts edited and texts restored (which ones), with the vulnerability's ID. The audit log never holds the comment or the texts (SEC-60, SEC-61).
- Comments and texts are untrusted: length limits on the server, and always shown as text, never as HTML or Markdown (SEC-16).
- Each endpoint has authorisation tests for every role, non-members, archived projects and other projects' IDs, which answer 404 (SEC-30, SEC-31, SEC-32).

**Out of scope for this item:** adjusting the CVSS vector and CAPEC (next 0.2 item, F-013); changing several vulnerabilities at once; verification (0.6); the reports that use the texts and the comment (0.8); assignment and mentions.

### F-013 Taxonomy and scoring
- Every finding has CWE and OWASP Top 10:2025 category; plus **CAPEC** attack patterns derived from MITRE's CWE↔CAPEC relationships. CAPEC is shown in the finding detail and the technical report, and verifiers record which CAPEC pattern they exercised. ATT&CK is not used.
- **CVSS 3.1 and 4.0** vectors and scores are stored for every finding. Each project chooses which version is shown in the UI and used in reports (default: 4.0).
- Score source: SCA findings take the CVE's published vectors (when only one version exists, the other is derived from it metric by metric and flagged as estimated; when none exists, both come from a default per severity reported by the source, medium when it reports none or unknown, and are flagged as estimated). Other findings get a default vector per rule or CWE, in both versions.
- Analysts can adjust the vector during triage with a justification (F-012); the original value is kept in the history.

#### Acceptance criteria (0.1)
- Every finding of the three 0.1 tools (Opengrep, Trivy dependencies, Trivy secrets) is stored in one model: category, tool and version, rule or vulnerability ID, title, description, CWE, OWASP Top 10:2025 category, confidence, CVSS 3.1 and 4.0 vectors and scores, and a location of its category.
- Each CVSS version of a finding says whether it is estimated. The UI marks estimated scores ("est." in the table, "4.0 estimated from 3.1" on the finding's page).
- Deriving one version from the other keeps the metrics both share and uses fixed, documented and tested values for the rest (for example 4.0 `AT:N`). The derived vector is scored like any other.
- CAPEC, analyst adjustments and history are 0.2.

#### Acceptance criteria (0.2): adjusting the CVSS vector
An adjustment belongs to a vulnerability (F-011), like its status and its report texts (F-012).

**Adjusting**
- `analyst` and above, and admins, adjust the base metrics of the CVSS version the project shows, on the finding's page. Each version is adjusted separately: the other one keeps its own vector and score.
- The editor starts from the current vector. The vector, score and severity follow each change, calculated by the server with the same code that scores findings.
- A justification is required, at most 2,000 characters. A vector equal to the original is not an adjustment and is refused.
- Restoring brings the original back, after confirming. It needs no justification.
- Any status can be adjusted. In an archived project nothing can be adjusted or restored.

**What it changes**
- The adjusted score and its severity are the vulnerability's everywhere in whisker: its page, the lists with their order, filters and counts, and the open findings of projects. The dashboard (0.2) and reports (0.8) use them too.
- An adjusted score is marked: "adj." in the lists; on the page, "Adjusted · original 9.3", who adjusted it and when. It is never marked as estimated.
- The CVEs and advisories of a dependency keep their own scores. The title and description still come from the finding with the highest original score.

**Across scans**
- A later scan never changes an adjusted vector. The original it is compared with is that of the newest scan that found the vulnerability.
- Exception: when a scan finds in a dependency a CVE or advisory it did not have, the adjustments of that vulnerability end, whatever its status, and its original score applies again. A new CVE is never hidden by an old decision, as with statuses (F-011). The history says which scan ended them.

**History, data and API**
- The history shows each adjustment with the version, both vectors and scores, the justification, who made it and when; and each restoration. The original is never overwritten.
- The audit log records that a vector was adjusted or restored, the version and both scores, without the justification.
- The change, its history entry and its audit entry are one transaction. The request says which vector the person saw: if it has changed since, it is refused with 409, and the page keeps what was chosen and written.
- The server accepts only the base metrics of the project's version, and always calculates the score itself. Every endpoint has authorisation tests with other projects' IDs (SEC-32). The justification is untrusted text, always escaped (SEC-16).

**Out of scope:** threat, environmental and supplemental metrics; adjusting the version that is not shown, one CVE of a dependency, or several vulnerabilities at once; changing the CWE.

#### Acceptance criteria (0.2): CAPEC
- The finding's page shows the CAPEC attack patterns that MITRE's catalogue relates to the vulnerability's CWE IDs. They are ways to attack that kind of weakness, not proof that one works here: only a verifier records the pattern it exercised (0.6).
- Each has its ID and name. Order: those of the highest-scored finding's CWE IDs first, then by MITRE's level (Standard, Detailed, Meta), then by number. The page shows the first three and offers the rest, because some CWEs have more than 50.
- Only the relationships of each CWE itself count, not those of broader or narrower CWEs. Deprecated patterns are left out. When there is none, the page says so: MITRE relates patterns to about a third of the CWEs.
- The CWE IDs on that page also show their names.
- The data is a versioned table in `taxonomy/`, generated from MITRE's published catalogues and embedded in the backend. whisker never downloads it when it runs. An ID the table does not know is shown without a name.

**Out of scope:** filtering or searching by CAPEC; CAPEC in lists; links to MITRE's site.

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

#### Acceptance criteria (0.2): version
- The sidebar shows the version of whisker next to its name, in small, muted text: "v0.2.0". It is part of every page of the app for a signed-in user. The sign-in and account setup pages do not show it.
- It is the version that was built: it is set in one place in the repo and needs no configuration when deploying.
- A build of `main` between releases shows the next version with `-dev`, such as "v0.3.0-dev", so that it is not taken for a release.

#### Acceptance criteria (0.5): link to the source code
- The AGPL asks that whoever uses a modified whisker over a network can get its source code (section 13). The version in the sidebar comes with a "Source code" link, on every page of the app for a signed-in user. The sign-in page does not have it, because the link would show the version there.
- It leads to the source code of the version that is running: by default, its tag in whisker's repository, or `main` in a development build.
- Whoever publishes a modified version sets their own address with an environment variable. It must be `http` or `https`; with any other value, whisker does not start and says why.

## 5. Non-functional requirements
- No external integrations or notifications in 1.0 (no webhooks, email, Jira). Scan status is visible only in the web UI.
- Everything runs with Docker Compose on a single host. No cloud dependency.
- No deployment-specific data in the repository.
- Security requirements in `security.md`.

