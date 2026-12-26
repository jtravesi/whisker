# Security requirements

The tool stores source code, target credentials and lists of unpatched vulnerabilities, and it sends attack traffic. It must be held to a higher bar than the apps it scans.

Baseline: **OWASP ASVS 5.0 level 2**. Requirement IDs (`SEC-xx`) are referenced from PRs.

## 1. Scanning safety
| ID | Requirement |
|---|---|
| SEC-01 | Every DAST scan runs against the explicit scope of its target (hosts, ports, paths). Requests outside scope are blocked by the scope-gateway and logged |
| SEC-02 | Private addresses are blocked unless an admin approves each one for its target. Loopback, link-local, cloud metadata and whisker's own addresses are always blocked. `localhost`, `127.0.0.1` and `::1`, written as such, mean the computer where whisker runs, never a container of whisker, and need the same approval. Addresses are checked on every connection |
| SEC-03 | An authorisation acknowledgement (who, when, scope) is recorded before the first dynamic scan of a target, and again after its scope is widened |
| SEC-04 | Targeted tools run with allow-listed options only (e.g. no `--os-shell` or bulk `--dump` in sqlmap). No denial of service, no destructive payloads |
| SEC-05 | Automated tests never target anything outside the local vulnerable apps in `tests/targets/` |
| SEC-06 | Sign-in hosts of a target are part of its authorised scope, but scans reach them only to sign in: never crawled or attacked, with a cap on requests in the scope-gateway |
| SEC-07 | Sign-in attempts are limited, and a scan that cannot sign in stops instead of going on without a session |

## 2. Isolation of tools and untrusted input
| ID | Requirement |
|---|---|
| SEC-10 | Tool containers are ephemeral, rootless, unprivileged, with read-only root FS, seccomp default profile and CPU/memory/time limits |
| SEC-11 | SAST containers run with no network. The vulnerability database they use is downloaded by a separate service (`trivy-db`) on its own network, without access to code, the database server or Docker, and mounted read-only. DAST containers have no network either: only the socket of their own scan in the scope-gateway |
| SEC-12 | `api` has no access to the Docker socket. `worker` reaches Docker only through a socket proxy that allow-lists both the API calls and the container settings a job may request (sandbox of SEC-10/11, allowed images, no host mounts, only the folder of its own scan in the scope-gateway, at most a `noexec` tmpfs at `/tmp` of a limited size) |
| SEC-13 | Uploaded archives: size and file-count limits, no path traversal (zip slip), symlinks not followed, never executed. Extracted only inside a sandboxed tool container (SEC-10, SEC-11), never in the api |
| SEC-14 | (Future, when Git cloning is added) no hooks, no submodules, size limits, tokens encrypted per SEC-40 |
| SEC-15 | All tool output and target responses are untrusted: size limits, XML without external entities, no `eval` or unsafe deserialisation |
| SEC-16 | Everything rendered in the UI is escaped; strict CSP without `unsafe-inline` or `unsafe-eval` |

## 3. Authentication and sessions
| ID | Requirement |
|---|---|
| SEC-20 | Passwords hashed with Argon2id; minimum length 12; breached-password check optional offline list |
| SEC-21 | Optional TOTP MFA; mandatory for administrators |
| SEC-22 | Progressive lockout / rate limiting on login |
| SEC-23 | Session cookies `HttpOnly; Secure; SameSite=Lax`, rotated on login, idle and absolute timeouts |
| SEC-24 | CSRF protection on every state-changing request |
| SEC-25 | First admin created through a one-time bootstrap (env var or CLI), never a default password |

## 4. Authorisation
| ID | Requirement |
|---|---|
| SEC-30 | Role-based access control enforced server-side on every endpoint and every query (deny by default) |
| SEC-31 | Project-level isolation: users only see projects they are members of, unless global role allows it |
| SEC-32 | Each API endpoint has authorisation tests, including IDOR cases |

## 5. Secrets and data protection
| ID | Requirement |
|---|---|
| SEC-40 | Target credentials, tokens, TOTP seeds, private keys and login scripts encrypted at rest with a key provided via environment, never stored in the DB. Only the api and the worker have the key |
| SEC-41 | Secrets are never returned by the API, written to logs, included in reports or error messages. The requests and responses stored with HTTP findings hide the credentials and the session of the test user, wherever they are |
| SEC-42 | Secrets found by the secrets scanner are stored redacted. The lines kept around a code finding, the steps of the path of its value and the paths of the routes of the code leave out those where the same scan found a secret |
| SEC-43 | Uploaded code and raw outputs have a configurable retention period and can be purged per project |
| SEC-44 | Credentials of a test user are only sent to the addresses set with them. Changing those addresses requires typing the credentials again |

## 6. Web security
| ID | Requirement |
|---|---|
| SEC-50 | Security headers: CSP, `X-Content-Type-Options`, `Referrer-Policy`, `frame-ancestors 'none'`; HSTS when served over TLS |
| SEC-51 | Input validated at every boundary with schemas; output encoded by context |
| SEC-54 | No SQL built by string concatenation; all queries go through sqlc with bound parameters |
| SEC-52 | Report generation does not render untrusted HTML server-side (no SSRF or script execution through report templates) |
| SEC-53 | Generic error messages for users; details only in server logs |

## 7. Audit and logging
| ID | Requirement |
|---|---|
| SEC-60 | Audit log of logins, user/role changes, scans launched (who, which target, which mode), triage changes, report exports, credential changes, targets and their scope, authorisations, private address approvals, login tests |
| SEC-61 | Logs are structured and free of secrets and personal data beyond user IDs |

## 8. Supply chain
| ID | Requirement |
|---|---|
| SEC-70 | All images and tool containers pinned by digest; dependencies locked |
| SEC-71 | New tool integrations require licence and maintenance review |
| SEC-72 | From 1.0: CI builds, SBOM, signed images and dependency updates via Dependabot or Renovate |
| SEC-74 | Tools with a history of supply chain compromise (currently Trivy, CVE-2026-33634) are pinned to vetted releases, signatures verified (cosign) before pinning, and upgraded only through reviewed PRs. Tools without an official image (currently Opengrep) are built from release binaries pinned by SHA-256, with the Cosign signature verified at build time against the exact signing identity |
| SEC-73 | `SECURITY.md` at repo root with private disclosure through GitHub Security Advisories |

## 9. Development practice
- Every PR fills in the security section of the template and references the `SEC-xx` it touches.
- Run `/security-review` locally before opening a PR.
- Before 1.0 the tool is scanned with itself (dogfooding) as a manual release step; from 1.0 it runs in CI.
