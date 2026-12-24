# Architecture

![Architecture overview](architecture.svg)

## 1. Style
**Modular monolith + workers.** One backend service with well-separated modules, a worker that orchestrates scans, and every security tool running in its own short-lived container. The product is an **aggregator**: it does not implement scanning engines, it runs open source tools, normalises their output and offers one place to triage and report.

Backend language: **Go**. Single static binary per service (`api`, `worker`), small images, strong concurrency for orchestrating many tool containers. Web stack: **chi** router, **spec-first API** with `docs/api/openapi.yaml` as the contract and **oapi-codegen** generating server interfaces (the frontend client is generated from the same file), **sqlc** + **pgx** for PostgreSQL with hand-written, reviewed SQL, versioned SQL migrations with **goose**, embedded in the binary and applied by a one-shot `migrate` service before `api` and `worker` start. Project-level authorisation is declared in the contract and enforced twice (SEC-30/31): every operation on a `{projectId}` path carries a `project:viewer|analyst|manager` scope, which the api middleware checks against the caller's role in that project before the handler runs (the api refuses to start if a project path lacks one); the `projects` service then repeats the check inside its own transaction, locking the project row for changes, and every project-scoped query filters by membership unless the caller is an admin. A project the caller cannot see answers 404. Route extraction uses tree-sitter through Go bindings (cgo). PDF reports are rendered from HTML in a sandboxed headless Chromium container with network disabled (SEC-52).

## 2. Scan modes
| Mode | What runs | Input |
|---|---|---|
| SAST only | Code analysis (Opengrep) + SCA + secrets | Source code |
| Black box | DAST, unauthenticated | Target URL |
| Gray box | DAST, authenticated | Target URL + credentials / login method |
| White box | Authenticated DAST + full SAST, with correlation between both | Source code + target URL + credentials |

## 3. Services
| Service | Role |
|---|---|
| `web` | SPA in **React + TypeScript + Vite** (react-router; session state from `GET /auth/me` with TanStack Query; route guards send restricted sessions to MFA enrollment or password change and keep the Users and Audit log screens for admins; the scan screens poll the API while an upload is extracted or a scan runs, and upload archives with `XMLHttpRequest` for real progress, with the same CSRF and session rules; an openapi-fetch middleware adds `X-CSRF-Token` and turns a 401 on a live session into the session-expired sign-in), built from the Claude Design handoff and served as static files by an unprivileged nginx container that also reverse-proxies `/api/` to `api` and is the only service with a published port. TanStack Query for data, TanStack Table for large findings lists, API client generated from `docs/api/openapi.yaml`, pnpm, Vitest and Playwright for tests |
| `api` | REST API (OpenAPI), authentication, RBAC, projects, scans, triage, reports. Never touches Docker |
| `worker` | Runs scan pipelines, launches tool containers, parses and normalises output, deduplicates, correlates |
| `postgres` | Persistent data and job queue |
| `docker-proxy` | whisker's own Docker socket proxy (`dockerproxy`, from the backend image), the only service with the Docker socket, reachable only from the worker on the internal `docker` network. It allow-lists the Engine API calls the job runner needs and the settings a job container may ask for (see Job runner below) |
| `trivy-db` | Downloads Trivy's vulnerability database to a volume that dependency scan jobs mount read-only. It has its own network with a way out to the internet (`egress`), shared with no other service, and no access to code, PostgreSQL or Docker |
| `oob` | Self-hosted interactsh server for out-of-band verification (SSRF, command injection, XXE). Reachable only from the scan network and the targets in scope |
| `scope-gateway` | The only way out to targets. For now it looks up the hosts of targets for the api (`scopegateway`, from the backend image; see Targets and their addresses below). With ZAP it becomes the egress proxy for all DAST traffic: it enforces the scope of the scan's target and records blocked requests. No access to PostgreSQL, Docker or the code |
| Tool containers | Ephemeral, rootless, resource-limited, pinned by digest. SAST jobs have no network; DAST jobs only reach the scope-gateway |

## 4. Tool integrations
| Category | Tool | Licence | Status |
|---|---|---|---|
| SAST (code) | Opengrep + project rule packs in `rules/` | LGPL-2.1 (rules: MIT) | Decided |
| SCA (dependencies) | Trivy (filesystem mode, offline DB) | Apache-2.0 | Decided |
| Secrets | Trivy secret scanner | Apache-2.0 | Decided |
| DAST | OWASP ZAP (Automation Framework, authentication helper) | Apache-2.0 | Decided |
| DAST known issues | Nuclei | MIT | Decided |
| Verification | sqlmap, Playwright headless browser, interactsh (OOB) | GPLv2 / Apache-2.0 / MIT | Decided |
| Import | Generic SARIF | — | Proposed |

Licence note: GPL tools run as separate processes in their own containers and are not linked or vendored, which is compatible with an MIT project. Check every new tool's licence. Trivy had its release pipeline compromised in March 2026 (CVE-2026-33634): its image is pinned by digest to a release outside the affected range, its signature is verified, and upgrades are reviewed manually (security.md SEC-74). Its vulnerability DB is refreshed by a separate job and mounted read-only. Opengrep has no official image: `tools/opengrep/` builds one from the release binary, pinned by version and SHA-256 per architecture with its Cosign signature verified at build time against the exact workflow identity of Opengrep's release pipeline, on a distroless static base pinned by digest, with the project rules baked in at `/rules` (`tools/README.md` explains upgrades). Its rules are the project's own (A-04).

### Adapter interface
Every tool is a plugin (`scans.Tool` in Go) with:
- a name, which is also its job kind and the value of the scan's `tools`
- a timeout, the longest a job of the tool may run
- `Spec(job) -> jobs.Spec`, or `ErrNotReady` when something the job needs is not there yet, which puts it back in the queue: image (pinned by digest), command, mounts, CPU/memory limits. The scheduler adds the sandbox, the labels and read-only mounts (tools receive the extracted code read-only, at `/src` unless the tool needs another place)
- `Parse(job, result) -> Outcome`: native output to the normalised model, including CWE, OWASP and CVSS mapping. It decides which exit codes mean success; its output is untrusted (SEC-15)

Adding a tool = adapter + real output fixtures + parser tests + taxonomy mapping. Nothing else changes.

### Scans (F-004, F-011 partial)
- Launching a scan, in one transaction under the project lock: the upload is marked as used with a single conditional update (one upload, one scan; not rejected, code not deleted), the scan gets the next number of its project, and one queued job per tool is recorded. An upload still being extracted is accepted: its jobs are not claimed until it is `ready`, and if extraction rejects it the scan fails (`upload_rejected`) in the rejection's transaction. Tools the worker does not run are refused (`tool_unavailable`).
- The worker's scheduler claims the oldest runnable job of its tools (`FOR UPDATE SKIP LOCKED` on the job and its scan together, at most `SCAN_CONCURRENCY` at a time), and marks job and scan `running`. As with extraction, the claim's start time is a lease (longest tool timeout + 5 min) and a token: outcomes are recorded only while the job still carries it.
- A job's outcome and the scan's settlement happen in one transaction after locking the scan, so the last job to finish always ends the scan: `done`, or `failed` (`tool_failed`) when any job failed. Timeouts, out-of-memory kills and oversized output fail the job; Docker or proxy failures and shutdowns put it back in the queue without failing it.
- Cancelling locks the scan and cancels its unfinished jobs, which voids the running job's claim. The worker running it checks its claim every few seconds; when it is gone it cancels the job's context and the runner kills and removes the container. Lock order everywhere: project, upload, scan, jobs.
- Retention: uploads used by a scan are never purged as unused; their code is deleted `CODE_RETENTION_DAYS` after the scan finishes (hourly, audited per project). A Manager's deletion keeps code that a queued or running scan uses. Tool containers left by a stopped worker are removed by the sweep, each tool against its own timeout (extraction jobs against theirs).

### Opengrep (F-004)
- The adapter (`opengrep` package) runs `opengrep scan --json` on `/src` with the rules baked into the image, the per-file timeout and size limit, and a fixed list of folders left out (`.git`, `node_modules`, `bower_components`, `vendor`, virtual environments, `site-packages`) plus minified files. The uploaded code does not decide what is scanned: `.semgrepignore` and `.gitignore` files and `nosemgrep` comments are not honoured. `--project-root /src` keeps it from looking for Git, which would need a writable `/tmp`; the image runs on the sandbox's read-only root with no tmpfs.
- Opengrep exits 0 when it finishes, with or without findings; files it skipped (size, minified) or failed on (parse errors, per-file timeouts) are listed in its output and become the job's file counts. Any other exit code is a tool error.
- Parsing treats the output as hostile (SEC-15): it must start like Opengrep's JSON (a log truncated by Docker loses its start), is decoded once with a result cap (`MaxFindings`, 20,000), and each result is checked: its rule must be one of the image's rules, its path must lie under `/src` (cleaned, no `..`, no control characters, at most 1,024 bytes, valid UTF-8), its positions must be ordered. Results that fail are dropped and counted in the worker log. Title, description, CWE, OWASP, confidence and CVSS come from the rule table embedded in the worker, never from the output; the snippet is cut to 20 lines and 2 KiB of valid UTF-8 without NUL.
- The rule table (`internal/opengrep/rules.gen.json`) is generated from `rules/` by `make gen`: the generator checks each rule's metadata (CWE in MITRE view 1450 and consistent with the declared OWASP category, CVSS vectors parsed and scored with `go-cvss`, enums, unique IDs, a test file per rule) and refuses `metavariable-pattern`, which needs a writable `/tmp`. `make check` also runs `opengrep --test` on the rules in the built image, sandboxed. The tool version is a constant checked against the Dockerfile.
- A project's scans take turns per tool: a job is not claimed while an older scan of its project has an unfinished job of the same tool (unless that scan's code is gone, which it can never run). Each tool's results therefore arrive in scan order, which grouping relies on (F-011).
- Findings are stored in the job's outcome transaction (`COPY`, with a timeout that grows with their number), so a cancelled or taken-over job stores none. Each Opengrep process stops a rule on one file at its share of three quarters of the job's memory, so a pathological file is counted as an error instead of getting the job killed. The worker holds each finished job's output while parsing it, so it refuses to start when its cgroup memory limit is below what `SCAN_CONCURRENCY` jobs at the larger of `OPENGREP_MAX_OUTPUT_MB` and `TRIVY_MAX_OUTPUT_MB` may need. The scheduler also checks every finding a tool returns against the column limits before storing it. The severity shown is computed when findings are read, from the project's CVSS version.

### Trivy (F-005, F-006)
- One package (`trivy`) holds two adapters, `trivy-sca` and `trivy-secrets`: `trivy fs --format json` with a single scanner each, an in-memory cache, no version check or telemetry, development dependencies included, and the folders the Opengrep adapter leaves out. The code is mounted at `/scan/src` and `/scan` is scanned, because Trivy skips `dev`, `proc` and `sys` at the root of what it scans. Configuration and ignore file options are given empty (the secret scanner's is the image's own), so files in the uploaded code are not honoured. The dependency job mounts the current version of the database read-only at `/trivy-db`; the date in that version's name is stored with the job. Trivy's own timeout is one minute over the runner's, so a slow job is always reported as a timeout.
- Parsing follows the same rules as Opengrep's (SEC-15): the output must start like Trivy's JSON, results are capped at `MaxFindings`, and one with a bad path, ID, package, version or position is dropped and counted in the worker log. Advisory texts are cut to the column limits and lose control and bidirectional characters. A vulnerability gets its published CWEs (CWE-1395 when it has none) and always the OWASP category of CWE-1395.
- The secrets adapter never decodes the matched line or the code around it, because Trivy masks only the secrets it recognises. The job's stderr is dropped (`DiscardStderr`) and parse errors do not quote the output (SEC-41, SEC-42). Type, CWE, confidence and vectors come from `taxonomy/trivy-secrets.json`, embedded in the worker; the image build compares that table with the rules in the source of the pinned Trivy version (checked by SHA-256) and fails when they differ.
- `scoring` picks the first valid vector of NVD, GitHub and Red Hat for each CVSS version, calculates the score, and estimates what is missing (`taxonomy/README.md`).
- The api cannot see the database volume. The worker, which mounts it read-only, records the current version's date in PostgreSQL every minute (`vulnerability_db`); `GET /scan-tools` reads it, and launching `trivy-sca` without it is refused. A database that disappears afterwards only delays the job.
- `make check` runs both jobs in the built image, sandboxed, on sample code and a small database generated on the spot (`internal/trivy/trivycheck`), and reads the results through the adapters.

### Vulnerability database (F-005)
- `tools/trivy/` builds the Trivy image from the official one (pinned by digest, Cosign signature verified at build time): the static binary on a distroless base, plus the updater (`trivydb` command) that the `trivy-db` service runs.
- The updater looks for a new database when it starts and every `TRIVY_DB_CHECK_INTERVAL`, and downloads it only when the current one's metadata says a new one is due. A download goes to a work directory of the `trivy-db` volume, is checked (schema, dates, regular files only) and renamed to `db-<publication time>`: a version that exists is complete and never changes. An older or equal publication is discarded. The replaced version is removed ten minutes later; a job that already opened it is not affected.
- A failed download keeps the current database and is retried after 1, 2, 4... minutes, up to an hour. A download needs 4 GiB free to start and stops when less than 1 GiB is left, since PostgreSQL and the uploads usually share the disk. The volume is locked while it changes, in case two stacks share it by mistake. The database's authenticity rests on TLS to the registry: its content is treated as untrusted, like tool output (SEC-15).

### Code storage and extraction (F-003)
- The api streams each uploaded archive to a storage volume shared with the worker (`uploads`, mounted at `/var/lib/whisker/uploads`), enforcing the size limit while it reads and checking the format from the file's magic bytes. It never parses the archive's contents. Each archive is written to a temporary file and renamed to the upload's id, durably, just before its record is committed; if the commit fails the file is left for the storage sweep.
- Upload streaming: nginx passes the body through as it arrives (no request buffering, no size limit of its own) and the api is the only authority on size. The upload endpoint has its own read deadline, moved forward on every read (a client that stalls for 60 s is dropped) with a 2 h overall cap, instead of the server-wide timeouts. A declared `Content-Length` over the limit is refused before reading; an undeclared one is cut at the limit. Uploads received at the same time are capped per api (`UPLOAD_MAX_CONCURRENT`), one per user, so a few slow uploads cannot hold every slot; an upload is refused when the volume's free space does not cover the archive limit for every upload being received.
- The worker extracts each archive as soon as its upload is committed, so a rejection shows before any scan is launched and scans start from ready code. The upload's row is the queue: the worker claims the oldest `uploaded` row (`FOR UPDATE SKIP LOCKED`, at most `EXTRACT_CONCURRENCY` at a time) and marks it `extracting`; the claim's start time is a lease (job timeout + 5 min) after which another claim may take over, and outcomes are recorded only while the row still carries that claim.
- Extraction runs as a sandboxed job (see Job runner below) built from the worker's own image (`worker extract --archive <file> --dest <dir>`, which prints one JSON result line). Only the upload's archive is mounted, read-only through a subpath of the `uploads` volume, plus an empty per-upload volume `whisker-code-<upload id>` (read-write, recreated for every attempt). The extractor writes through `os.Root`, so no entry can escape the destination, and enforces the size, file-count and path limits itself (a Docker volume has no quota).
- Outcomes: `ready`, with the file, byte and skipped-entry counts; `rejected` with the extractor's reason; a job that runs out of time or memory is rejected as too large. A rejected upload's files are deleted (its record is marked) and the rejection is audited. A job that fails inside the sandbox (non-zero exit, unreadable result) is retried after a minute and rejected as unsupported on the third failure. When Docker or the proxy cannot be reached nothing is counted: the upload waits and is retried every minute. The job's result is untrusted (SEC-15): one strict JSON line whose counts must fit the limits; its log goes to the worker log only (SEC-53).
- Tool containers mount the extracted code read-only. Deleting code (by a Manager, by retention, or because the upload was rejected) marks the upload record (`files_deleted_at`) and keeps it. The api never deletes stored archives: the worker's storage sweep, every 10 minutes, removes the archives of marked uploads, archives whose record is gone (deleted with their project, or never committed: only once they are an hour old) and abandoned temporary files, and the `whisker-code-*` volumes of marked or deleted uploads (a volume still in use waits for the next sweep).

### Targets and their addresses (F-002, SEC-02)
- The api has no way out to the network, so the `scope-gateway` looks up names for it. It answers on a Unix socket in a volume that only the two share (`gateway-socket`, read-only for the api): no network reaches it, so neither scanned applications nor tool containers can, and it needs no password. Scopes of scans will go through another socket that only the worker mounts.
- Saving a target looks up its hosts before the transaction, and only for people who may save it. If the gateway does not answer, or DNS fails for a name, nothing is saved (503, `resolver_unavailable`): a failed lookup is not a name that does not exist.
- `internal/scope` classifies each address: public, private (an admin can approve it) or never. The last one includes loopback, link-local, reserved ranges, cloud metadata and whisker's own networks. IPv6 that carries an IPv4 address (mapped, NAT64, 6to4) counts as the one it carries. One address of the last kind refuses the target.
- `localhost`, `*.localhost`, `127.0.0.1` and `::1`, written as such, are the computer where whisker runs (`scope.ThisComputer`), because in a container they would be the container itself. They are private and are stored with the address `127.0.0.1`, which no other host can have. The port where whisker is published is refused on them. The same port on another address of the computer, such as its address in the local network, is an ordinary private one: whisker does not know that it is the same computer.
- Only `docker-proxy` can see which networks and published ports are whisker's. It finds its own Compose project and writes them to a file in the `stack-info` volume, when it starts and every minute; the gateway mounts it read-only and gives them to the api with the addresses. No client of the proxy can ask for them. If the file is missing, broken or more than 10 minutes old, no target can be saved. A network from outside the project that the operator adds to a service, such as the one of a reverse proxy, counts as an ordinary private one: it has other applications too.
- Each private address of a host and port has a row with its status: `pending`, `approved`, `refused` or `revoked`. New ones are asked for on their own, and a refused or revoked one only when a Manager asks again. A request for an address that the host no longer has is deleted; an approval stays for when it has it again. A name that does not resolve keeps what it had.
- The people of a project see that a host is private and its status, never the address: whoever creates a project manages it, and could otherwise map the internal network. Admins see it, and it is in the audit log, which only they read.
- What was found when saving is a snapshot. The gateway will check each connection of a scan again.

### Job runner (SEC-10..12)
- The worker reaches Docker only through `docker-proxy` (Engine API pinned to v1.45, the first with volume subpaths); the api has no Docker access at all. The runner (`jobs` module) builds every job container with the same sandbox, which callers cannot change: user 65532, `network: none`, read-only root filesystem, all capabilities dropped, `no-new-privileges`, the daemon's default seccomp and AppArmor profiles, CPU, memory (no swap), pids and time limits, and `json-file` logs capped at 1 MiB unless the tool asks for more (Opengrep: six times its output cap plus 32 MiB for its stderr, since Docker stores each line JSON-encoded, `<` as `\u003c`). Reading a log gets a second per MiB on top of the usual call timeout. It creates, starts and waits for the container, kills it at the timeout, reads its output (capped, and read no further than the log size), and always removes it; leftovers of a worker that stopped mid-job are removed by the sweep. Jobs never pull or build images.
- The proxy denies by default. It forwards only: ping; inspecting an allowed image; creating a container named `whisker-job-<uuid>`; start, wait, kill, inspect, logs and remove of containers labelled `whisker.managed=true` (checked upstream first, then forwarded by full id); listing containers and volumes (filter forced to that label); creating and removing `whisker-code-<uuid>` volumes (local driver, no driver options, which could bind a host path). Create bodies are decoded strictly into the subset of fields whisker uses, so `Privileged`, `Binds`, `Devices`, `CapAdd`, host namespaces and the like cannot even be expressed, and must carry the sandbox above, a log (max-size times max-file) no larger than `DOCKER_PROXY_MAX_LOG_MB`, an image from `DOCKER_PROXY_IMAGES`, and volume mounts only: a code volume, the uploads volume read-only through a subpath that is an upload id, or the vulnerability database volume read-only through a subpath that is one version. A job may also have one `tmpfs`, at `/tmp`, with fixed options (`noexec`, `nosuid`, `nodev`) and at most 256 MiB. The proxy forwards its own encoding of what it checked, never the client's bytes, and rebuilds every query string. A compromised worker can therefore start more sandboxed jobs, but not a privileged container, a host mount or a container on a real network.
- The proxy runs as root without capabilities (enough to open a socket owned by root, or by the user running rootless Docker), with a read-only root filesystem.

## 5. Backend modules
| Module | Responsibility |
|---|---|
| `auth` | Users, sessions, roles and permissions, audit log |
| `projects` | Projects, members, credentials, code uploads |
| `targets` | Targets of dynamic scans, the record of who authorised testing them, and the approval of their private addresses |
| `gateway` | The scope-gateway and its client |
| `scope` | The rules of a scope: how hosts and paths are written, what a scope allows and what widens it. No database or network, so the api and the scope-gateway use the same code |
| `scans` | Scan lifecycle: queued → running → done / failed / cancelled, one sandboxed job per tool; the tool adapter interface and the worker's scheduler |
| `tools` | Adapters, one package per tool (`opengrep`, `trivy`) |
| `jobs` | Sandboxed job runner through the Docker proxy (SEC-10..12) |
| `findings` | Normalised findings, fingerprints, deduplication across tools and scans |
| `correlation` | Linking SAST and DAST findings in white box mode |
| `taxonomy` | CWE, OWASP Top 10:2025 and MITRE mapping data (the OWASP table is embedded from `taxonomy/`) |
| `scoring` | CVSS vectors and scores, severity |
| `triage` | Triage states, comments, assignment, history |
| `reports` | Executive and technical report generation |

Modules talk through internal service interfaces, never through each other's tables.

### Authentication and authorization (F-001)
- **Accounts and sessions** (`auth` module): passwords hashed with Argon2id (OWASP parameters, concurrency-bounded); server-side sessions identified by a 256-bit random token stored only as its SHA-256; `__Host-whisker_session` cookie (`HttpOnly; Secure; SameSite=Lax`). Idle and absolute timeouts are configurable; the worker purges expired sessions hourly. Progressive lockout is an atomic counter on the user row.
- **Authorization from the contract**: every operation in `docs/api/openapi.yaml` needs a session unless it declares `security: []`. Scopes on `sessionCookie` name the roles (`restricted` admits sessions limited to MFA enrollment or password change, `admin` needs the Admin role). The api builds its rule table from the embedded spec at start-up and refuses to start on unknown schemes or scopes; a route without a rule is denied. Requests are also validated against the schema (SEC-51).
- **CSRF**: unsafe methods must come from the same origin (`Origin` equal to `Host`, `Sec-Fetch-Site` same-origin when present) and, when authenticated, carry the session's `X-CSRF-Token`. The operator's reverse proxy must preserve the `Host` header.
- **Client IP** for the audit log: the rightmost `X-Forwarded-For` entry (appended by the web container's nginx), skipping the operator's proxies listed in `TRUSTED_PROXIES`.
- **Audit log** (`audit` module): written in the same transaction as the change; a database trigger rejects UPDATE and DELETE.
- **First admin**: `BOOTSTRAP_ADMIN_*` while no user exists, or `api users create` in the api container. `api users reset-mfa` recovers a locked-out last admin.
- **MFA**: TOTP (RFC 6238, implemented in `auth`), each time step accepted once. Seeds are encrypted by the `secrets` module: AES-256-GCM with `SECRETS_ENCRYPTION_KEY`, the additional data binding each ciphertext to its user row. Admin invariant checks (no self-lockout, at least one active admin with MFA) run under the target's row lock plus a transaction-wide advisory lock, so two admins cannot remove each other at once.

## 6. Core data model
- **Project**: name (unique slug), description, report language, CVSS version shown, created by and at, archived at (archived projects are read-only), members with roles (`manager`, `analyst`, `viewer`, plus who added them and when), targets, and later credentials (encrypted). Deleting an archived project cascades to everything that references it; audit log entries keep the project ID (no foreign key) and its name in their details.
- **Target** (F-002): project, name (unique ignoring case), start URL, allowed hosts with their ports, allowed and excluded paths, requests per second, whether invalid certificates are accepted, and a version that grows with every edit. Hosts and paths are stored normalised: lower case names, canonical addresses, decoded paths. What could be read in two ways is refused. Editing and authorising say which version the person saw, and get a 409 if it is another.
- **Target host**: also when it was last looked up and whether it resolved. Hosts saved before there were checks have no date, and no scan may use them until their target is saved again.
- **Target address** (SEC-02): a private address of a host and port of a target, its status, who asked for it and who decided, when, and the reason of a refusal.
- **Target authorisation** (SEC-03): target, sequential number, the scope as it was, reference, recorded by and at. The newest one counts. Only its end is ever added: who widened the scope, when and what widened it. An edit that widens an authorised scope is refused until the person accepts that it ends the authorisation; the edit, the end and their audit entries are one transaction, under the project lock.
- **Code upload** (a code source; Git repositories can be added later as another kind): project, original file name, size, SHA-256, uploaded by and at, status (`uploaded`, `extracting`, `ready`, `rejected` with a reason), extraction attempts, back-off and claim time, when it was extracted with file, byte and skipped-entry counts, and when its files were deleted.
- **Code upload** also records when a scan was launched on it (one upload, one scan).
- **Scan**: project, sequential number within the project, mode, tools, code upload (for SAST, unique), status (`queued`, `running`, `done`, `failed` with `upload_rejected` or `tool_failed`, `cancelled`), launched by, cancelled by, created/started/finished.
- **Scan job**: scan, tool, status (`queued`, `running`, `done`, `failed` with a reason, `cancelled`), back-off, claim time, finished, findings count, and the counts of files scanned, skipped and with errors (Opengrep) or the number of lockfiles read and the date of the vulnerability database used (`trivy-sca`).
- **Vulnerability database**: one row with the date of the database scans can use now; none until the first download.
- **Finding**: `id, scan_id, category (sast|sca|secrets|dast), tool, tool_version, rule_id, title, description, cwe[], capec[], owasp_top10, cvss {v3_1: {vector, score}, v4_0: {vector, score}, estimated}, severity, confidence, location` where location is one of:
  - code: `file, start_line, end_line, snippet, dataflow[]`
  - dependency: `package, version, ecosystem, fixed_version, cve[]`
  - secret: `file, line, secret_type, redacted_match`
  - http: `method, url, path_template, parameter, evidence (request/response)`
  - plus `fingerprint` and `raw_ref`.
- Findings come from Opengrep and Trivy. A database constraint gives each category its own location and nothing of the others: code (file, start and end line and column, snippet), dependency (the lockfile as the file, package, installed and fixed versions, ecosystem; the vulnerability ID is the rule ID) or secret (file, lines, kind of secret). A secret stores no match, not even a redacted one (SEC-42). Each CVSS version has its own `estimated` flag. CAPEC is not stored but computed (section 7). There is no dataflow or raw reference yet. Severity is not stored: it is the rating of the score in the project's CVSS version. The projects list's last scan and open-finding counts are not stored either: they are computed when projects are read, for the projects the caller may see, from the newest scan and the open and confirmed vulnerabilities of each.
- **Vulnerability** (what the dashboard shows): one or more findings deduplicated or correlated into one issue, with triage state, assignee, CVSS (tool-provided or analyst-adjusted), history.
  - Stored since 0.2: project, fingerprint and the version of its method, category, tool, file, status (`open`, `confirmed`, `false-positive`, `accepted-risk` or `fixed`), first and last scan, and, for each CVSS version, the highest score in its last scan with the finding that has it.
  - A finding belongs to the vulnerability of its project with the same fingerprint (a foreign key on both columns).
- **Vulnerability event**: an entry of its history, never changed: a status change (from and to, caused by a scan or by a person, never both), a comment, a report text edited or restored, with the text it replaced (kept in the data only: the API does not return it), or a CVSS vector adjusted, restored or ended by a scan, with both vectors and scores. The justification of an adjustment has its own column, so that it is never taken for the status comment. A person's status change can carry a comment. When it was first found is not an event: it is the first scan.

Fingerprints keep findings stable across scans so triage carries over (new / persistent / fixed). They are made and grouped in `internal/vulns` (F-011):
- A fingerprint is a SHA-256 of the fields in the F-011 table. Extraction records the archive's only top-level folder, if it has one, so paths can leave it out. Of the matched code it uses the first 1,024 bytes without whitespace.
- When a job is done, its findings are stored and grouped in its outcome's transaction: new vulnerabilities are created, `fixed` ones found again go back to the status they had (`open` if a person had marked them fixed), and the tool's `open` and `confirmed` ones that were not found become `fixed`, except in files the tool skipped or failed on. `false-positive` and `accepted-risk` stay, except for a package with a CVE or advisory that no earlier scan found in it, which goes back to `open`. A failed or cancelled job changes nothing.
- People change the status and comment in `internal/triage`: the change, its history entry and its audit entry are one transaction, which locks the project and then the vulnerability. The request says which status the person saw, and gets a 409 if it is no longer that one. Grouping locks its tool's vulnerabilities before it reads their statuses, so a scan and a person never overwrite each other. The status comment, the one reports will include, is computed: the latest comment since the vulnerability got its current status.
- The report texts (title, description, impact, remediation, reproduction steps) are the tool's until someone edits them. An edit is a row in `vulnerability_texts`; restoring deletes it, so a text that is not edited always follows the newest scan. `texts_version` changes with each edit, and one based on an older version gets a 409. They are saved like a status: one transaction, same locks, with the names of the texts in the audit log.
- The CVSS vector people adjust (F-013) is a row in `vulnerability_scores`, one for each version. The original stays in the findings and in the vulnerability, and applies again when the row is deleted. An adjustment is saved like a status: one transaction, same locks, with the version and both scores in the audit log. The request says which version and vector the person saw, and gets a 409 if either has changed. `internal/scoring` calculates every score, also for the editor (`GET /cvss`), and accepts only base metrics from people.
- The adjusted score replaces the original where vulnerabilities are read: order, filters, counts and severity. The lead, and with it the title, is still chosen by the original score. When a job finds in a dependency a CVE or advisory that no other scan found, it deletes the adjustments of both versions, whatever the status, and records it in the history.
- The API reads vulnerabilities, not findings (`internal/findings`). What a vulnerability shows comes from its lead, the finding of its last scan with the highest original score in the project's CVSS version, so changing the version can change its title and severity too. Whether it is new is computed when it is read.
- One query applies the search and every filter, and returns the IDs of the page with the total and the count of each severity, so they always agree. A second one reads that page. The same query serves a project's list and the one of all projects (`GET /vulnerabilities`): it starts from the projects the caller may see, by membership or as an admin, so nothing in the answer counts any other, and scores each vulnerability in its project's CVSS version. With 20,000 vulnerabilities, in one project or spread over 20, a list takes about 0.2 s, and 0.5 s at most with 40,000, without extra indexes.
- Changing the method needs a new version and a migration that recomputes the stored fingerprints.
- Migration 11 is written in Go because it computes fingerprints: it groups what 0.1 stored, with its own copy of the SQL so later schema changes do not break upgrades. While an upgrade runs, a 0.1 worker cannot store findings without a fingerprint: its job runs again on the new version. A scan that 0.1 left unfinished may end after a newer one; it then adds its findings and changes no existing vulnerability.

## 7. Taxonomy and scoring
- **CWE** (MITRE) is the pivot. Tools that do not report CWE get it from per-tool mapping tables.
- **OWASP Top 10:2025** is derived from CWE using MITRE's CWE view 1450 (*OWASP Top Ten (2025) Category*): `taxonomy/owasp-top10-2025.json`, generated from the CWE catalogue by `backend/internal/taxonomy/importcwe` (see `taxonomy/README.md`), maps each of its 249 CWEs to exactly one category.
- **CAPEC** attack patterns derived from MITRE's CWE↔CAPEC relationships, computed when a finding is read from an embedded table (`taxonomy/cwe-capec.json`), so a newer table applies to every finding; verifiers record the CAPEC pattern they exercised. ATT&CK is not used.
- **CVSS**: both 3.1 and 4.0 vectors stored per finding; the project setting selects which one is displayed and reported. SCA findings take the CVE's vectors, and a version it lacks is estimated and flagged; others get default vectors per rule (Opengrep rule metadata) or per CWE (tables in `taxonomy/`), adjustable by analysts. Qualitative rating: critical from 9.0, high from 7.0, medium from 4.0, low above 0, none at 0.
- Mapping tables are versioned data files under `taxonomy/`, with tests.

## 8. Reports
Two report types generated from the triaged vulnerabilities of a project or scan:
- **Executive**: risk summary, counts by severity and OWASP category, trends, top issues.
- **Technical**: every vulnerability with description, location, evidence, CVSS vector, CWE/OWASP, reproduction steps and remediation.
Formats: HTML and PDF from a single HTML template (PDF rendered in a sandboxed headless browser or HTML-to-PDF library with network disabled, SEC-52). Report texts come from the vulnerability's triage-edited fields.

## 9. Deployment (Docker)
- `docker-compose.yml` runs the full stack; `docker-compose.check.yml` holds the toolchain for `make gen` and `make check` (separate project, ephemeral test database); `docker-compose.e2e.yml` runs a throwaway stack plus Playwright for `make e2e`, the browser sharing the web container's network so it uses `localhost` (a secure context for the `Secure` cookie), with credentials generated per run; its worker and docker-proxy run real sandboxed extraction, Opengrep and Trivy jobs (Trivy with a small database generated for the run, so nothing is downloaded), so the tests upload and scan code end to end, and `make e2e` removes the job containers and volumes labelled with the stack afterwards; `docker-compose.dev.yml` adds hot reload; `docker-compose.targets.yml` starts vulnerable apps for local testing.
- All configuration via environment variables; `.env.example` contains placeholders only. Nothing from any real deployment lives in the repo.
- Networks: `frontend`, `backend`, `docker` (worker ↔ docker-proxy only, internal), `egress` (trivy-db only, outbound), `targets` (scope-gateway only, outbound), `scan` (DAST jobs ↔ scope-gateway). SAST and extraction jobs run with `network: none`.
- TLS termination is left to the operator's reverse proxy; the stack exposes one configurable port. The UI must be reached over HTTPS or from `localhost`, because the session cookie is `Secure`.
- Multi-stage builds, minimal base images, non-root users, images pinned by digest.

## 10. Repository layout
```
/                 CLAUDE.md, README.md, LICENSE (MIT), SECURITY.md, Makefile, docker-compose*.yml, .env.example
/docs             specs.md, architecture.md, architecture.svg, security.md, roadmap.md, api/openapi.yaml, ui/
/backend          service code and tests
/web              frontend
/rules            Opengrep rule packs with tests
/taxonomy         CWE / CAPEC / OWASP / CVSS mapping data
/tools            Dockerfiles and adapter configuration for tool containers
/tests/targets    vulnerable apps for local integration tests
/.github          PR and issue templates (no workflows until 1.0)
```

## 11. Decisions
| ID | Decision |
|---|---|
| A-01 | Backend in Go |
| A-02 | Frontend in React + TypeScript + Vite |
| A-03 | chi + oapi-codegen (spec-first) + sqlc + pgx |
| A-04 | Opengrep rules are written by the project (MIT). Third-party rule sets under the Commons Clause (`opengrep-rules`, `semgrep-rules`) are not vendored |

Security requirements are in `security.md`.
