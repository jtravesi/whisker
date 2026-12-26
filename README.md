<p align="center"><img src="docs/brand/logo-lockup-dark.svg#gh-dark-mode-only" alt="whisker" width="320"><img src="docs/brand/logo-lockup-light.svg#gh-light-mode-only" alt="whisker" width="320"></p>

# whisker

**whisker** is an open source, self-hosted aggregator of security tools for web applications. It runs SAST (code with Opengrep, dependencies and secrets with Trivy) and DAST (OWASP ZAP and targeted tools) in black box, gray box and white box modes, verifies exploitability, and unifies every finding in one web dashboard for triage and reporting. Findings are mapped to CWE, CAPEC and OWASP Top 10:2025 and scored with CVSS 3.1 and 4.0.

> Status: early development. Version 0.4 scans source code (code analysis, dependencies and secrets) and running applications, without signing in to them (black box) or signed in as a test user (gray box), follows each vulnerability across scans, and lets you triage it; linking what is found in the code with what is found in the running application starts in 0.5. See the [changelog](CHANGELOG.md) and the [roadmap](docs/roadmap.md).

## Documentation
- [Specifications](docs/specs.md)
- [Architecture](docs/architecture.md)
- [Security requirements](docs/security.md)
- [Roadmap](docs/roadmap.md)
- [Changelog](CHANGELOG.md)
- [UI design handoff](docs/ui/README.md)
- [Brand assets](docs/brand/)
- [API contract](docs/api/openapi.yaml)

## Running
Everything runs with Docker; the host only needs Docker and Make.

```sh
cp .env.example .env   # then fill in the values
make secret-key        # paste the output as SECRETS_ENCRYPTION_KEY in .env
make up                # build and start the stack on APP_PORT (web UI and /api)
make down              # stop it
```

Open `http://localhost:<APP_PORT>` and sign in.

### First admin
Either set `BOOTSTRAP_ADMIN_USERNAME` and `BOOTSTRAP_ADMIN_PASSWORD` in `.env` before the first `make up` (remove them afterwards), or create the account from the CLI:

```sh
docker compose exec api /usr/local/bin/api users create --username admin --role admin
```

The CLI prints a temporary password that must be changed at first sign-in. Admins must set up two-factor authentication.

Serve the UI over HTTPS (your own reverse proxy, preserving the `Host` header) or open it from `localhost`: the session cookie is `Secure`.

### Scanning an application on your own computer
whisker runs in containers, so a scan cannot reach an application that only listens on `127.0.0.1`. You can:
- add it as a target by its domain, if it has one in your network, or
- make it listen on all the addresses of the computer (`0.0.0.0`) or on Docker's one (usually `172.17.0.1` on Linux), and add it as `http://localhost:<port>/`.

In both cases an admin approves its private address.

## Development
```sh
make gen     # regenerate code from docs/api/openapi.yaml and SQL
make check   # lint, type check and tests, inside containers
make e2e     # browser end-to-end tests on a throwaway stack
```

## Legal and responsible use
Only scan applications you are authorised to test. Dynamic scans and exploitability checks send attack traffic to the declared targets.

## License
Copyright (C) 2026 José Carlos Travesí del Águila

whisker is free software under the [GNU Affero General Public License, version 3](LICENSE) (`AGPL-3.0-only`). You can use, study, change and share it. If you distribute it, or let other people use a version that you changed over a network, you have to offer them its source code under the same license. The "Source code" link under the version leads to the code of whisker; if you changed it, set the address of yours in `SOURCE_URL` (see `.env.example`).

Versions 0.1 to 0.3 were published under the MIT license, which still applies to them. The security tools that whisker runs keep their own licenses, listed in the [architecture](docs/architecture.md#4-tool-integrations).
