<p align="center"><img src="docs/brand/logo-lockup-dark.svg#gh-dark-mode-only" alt="whisker" width="320"><img src="docs/brand/logo-lockup-light.svg#gh-light-mode-only" alt="whisker" width="320"></p>

# whisker

**whisker** is an open source, self-hosted aggregator of security tools for web applications. It runs SAST (code with Opengrep, dependencies and secrets with Trivy) and DAST (OWASP ZAP and targeted tools) in black box, gray box and white box modes, verifies exploitability, and unifies every finding in one web dashboard for triage and reporting. Findings are mapped to CWE, CAPEC and OWASP Top 10:2025 and scored with CVSS 3.1 and 4.0.

> Status: pre-release, under active development. See [docs/roadmap.md](docs/roadmap.md).

## Documentation
- [Specifications](docs/specs.md)
- [Architecture](docs/architecture.md)
- [Security requirements](docs/security.md)
- [Roadmap](docs/roadmap.md)
- [UI design handoff](docs/ui/README.md)
- [Brand assets](docs/brand/)
- [API contract](docs/api/openapi.yaml)

## Running
Everything runs with Docker; the host only needs Docker and Make.

```sh
cp .env.example .env   # then fill in the values
make up                # build and start the stack on APP_PORT (web UI and /api)
make down              # stop it
```

## Development
```sh
make gen     # regenerate code from docs/api/openapi.yaml and SQL
make check   # lint, type check and tests, inside containers
```

## Legal and responsible use
Only scan applications you are authorised to test. Dynamic scans and exploitability checks send attack traffic to the declared targets.

## License
[MIT](LICENSE)
