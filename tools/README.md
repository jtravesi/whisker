# tools

Dockerfiles and adapter configuration for the tool containers (Opengrep, Trivy, ZAP, Nuclei, sqlmap, headless browser, interactsh). Images pinned by digest.

## opengrep

Opengrep has no official image, so `opengrep/Dockerfile` builds one (`whisker-opengrep:local`, built by `make up` and `make check`). It downloads the release binary for the build architecture, checks its SHA-256 and verifies its Cosign signature against the exact identity of Opengrep's release workflow (SEC-74), then copies it with the project's rules (`rules/`, passed as the `rules` build context) onto a distroless static base. The worker runs it as a sandboxed job (no network, read-only root and code, no capabilities).

To upgrade (a reviewed PR, SEC-74):

1. Read the release notes and check the release is signed by the same workflow (`OPENGREP_IDENTITY`). A new identity needs its own review.
2. Download `opengrep_linux_x86` and `opengrep_linux_aarch64` with their `.sig` and `.cert`, verify them with `cosign verify-blob` and the identity and issuer from the Dockerfile, and take their SHA-256.
3. Update `OPENGREP_VERSION` and both `OPENGREP_SHA256_*` in the Dockerfile, and `Version` in `backend/internal/opengrep/opengrep.go` (a test checks they match).
4. Rebuild and run `make check` (the rule tests run in the new image). If the JSON output changed, capture a new `backend/internal/opengrep/testdata/scan.json` and check the parser tests still describe it.

## trivy

`trivy/Dockerfile` builds `whisker-trivy:local` (by `make up` and `make check`) from Trivy's official image, pinned by digest. It verifies the image's Cosign signature against the exact identity of Trivy's release workflow for that version (SEC-74) and copies only the static binary onto a distroless base, with the secret scanner's configuration (`trivy/secret.yaml`) and the database updater (`backend/cmd/trivydb`). The same image runs the scan jobs (no network, F-005 and F-006) and the `trivy-db` service, which downloads the vulnerability database.

To upgrade (a reviewed PR, SEC-74):

1. Read the release notes and Trivy's security advisories, and prefer a release that has been out for a couple of weeks.
2. Update `TRIVY_VERSION` and the digest in `TRIVY_IMAGE` together. The build fails if the image is not signed by the release workflow of that version; a new workflow identity needs its own review.
3. Check `trivy/secret.yaml` against Trivy's built-in allow rules (`pkg/fanal/secret/builtin-allow-rules.go`): new path exclusions must be turned off too.
4. Review the changes to the built-in secret rules (`pkg/fanal/secret/builtin-rules.go`), update that file's SHA-256 (`TRIVY_RULES_SHA256`) and bring `taxonomy/trivy-secrets.json` in line: the build prints the rules that differ. Run `make gen`.
5. Update `Version` in `backend/internal/trivy/trivy.go` (a test checks it matches the Dockerfile).
6. Check the database schema is still the one `backend/internal/trivydb` expects, rebuild and run `make check`, which also runs both jobs on sample code. If the JSON output changed, capture new files in `backend/internal/trivy/testdata` and check the parser tests still describe them.
