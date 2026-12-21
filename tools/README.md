# tools

Dockerfiles and adapter configuration for the tool containers (Opengrep, Trivy, ZAP, Nuclei, sqlmap, headless browser, interactsh). Images pinned by digest.

## opengrep

Opengrep has no official image, so `opengrep/Dockerfile` builds one (`whisker-opengrep:local`, built by `make up` and `make check`). It downloads the release binary for the build architecture, checks its SHA-256 and verifies its Cosign signature against the exact identity of Opengrep's release workflow (SEC-74), then copies it with the project's rules (`rules/`, passed as the `rules` build context) onto a distroless static base. The worker runs it as a sandboxed job (no network, read-only root and code, no capabilities).

To upgrade (a reviewed PR, SEC-74):

1. Read the release notes and check the release is signed by the same workflow (`OPENGREP_IDENTITY`). A new identity needs its own review.
2. Download `opengrep_linux_x86` and `opengrep_linux_aarch64` with their `.sig` and `.cert`, verify them with `cosign verify-blob` and the identity and issuer from the Dockerfile, and take their SHA-256.
3. Update `OPENGREP_VERSION` and both `OPENGREP_SHA256_*` in the Dockerfile, and `Version` in `backend/internal/opengrep/opengrep.go` (a test checks they match).
4. Rebuild and run `make check` (the rule tests run in the new image). If the JSON output changed, capture a new `backend/internal/opengrep/testdata/scan.json` and check the parser tests still describe it.
