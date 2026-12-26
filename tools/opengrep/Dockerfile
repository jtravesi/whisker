# syntax=docker/dockerfile:1

# Opengrep image built by the project (F-004, SEC-70, SEC-74). The release
# binary is pinned by version and SHA-256 and its Cosign signature is
# verified against the release workflow's identity before it is copied in.
# The project's rules (the `rules` build context) are baked in, so the rules
# version follows the whisker version. See tools/README.md to upgrade.

# Images pinned by digest (SEC-70). Update tag and digest together.
ARG FETCH_IMAGE=golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50
ARG COSIGN_IMAGE=ghcr.io/sigstore/cosign/cosign:v3.1.7@sha256:14c59b6bf8c81a92558aef3628978860e0ca4997797cff8d1bb363d61266134d
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

FROM ${COSIGN_IMAGE} AS cosign

FROM ${FETCH_IMAGE} AS fetch
# Keep OPENGREP_VERSION in step with backend/internal/opengrep (a test
# checks it).
ARG OPENGREP_VERSION=2.2.0
ARG OPENGREP_SHA256_AMD64=c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74
ARG OPENGREP_SHA256_ARM64=135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca
ARG OPENGREP_IDENTITY=https://github.com/opengrep/opengrep/.github/workflows/rolling-release.yml@refs/heads/main
ARG OPENGREP_ISSUER=https://token.actions.githubusercontent.com
ARG TARGETARCH
COPY --from=cosign /ko-app/cosign /usr/local/bin/cosign
WORKDIR /fetch
RUN set -eu; \
    case "${TARGETARCH}" in \
      amd64) asset=opengrep_linux_x86; sum="${OPENGREP_SHA256_AMD64}" ;; \
      arm64) asset=opengrep_linux_aarch64; sum="${OPENGREP_SHA256_ARM64}" ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    base="https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/${asset}"; \
    for f in "" .sig .cert; do curl -fsSL --proto '=https' --tlsv1.2 -o "opengrep${f}" "${base}${f}"; done; \
    echo "${sum}  opengrep" | sha256sum -c -; \
    cosign verify-blob \
      --certificate opengrep.cert --signature opengrep.sig \
      --certificate-identity "${OPENGREP_IDENTITY}" \
      --certificate-oidc-issuer "${OPENGREP_ISSUER}" \
      opengrep; \
    chmod 0555 opengrep

# The program that scan jobs run (backend/cmd/opengrepscan).
FROM ${FETCH_IMAGE} AS build
ENV GOTOOLCHAIN=local GOFLAGS=-buildvcs=false CGO_ENABLED=0
WORKDIR /src
COPY --from=backend go.mod go.sum ./
COPY --from=backend cmd/opengrepscan ./cmd/opengrepscan
COPY --from=backend internal/opengrep/codelines ./internal/opengrep/codelines
COPY --from=backend internal/opengrep/js ./internal/opengrep/js
COPY --from=backend internal/opengrep/routes ./internal/opengrep/routes
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -ldflags="-s -w" -o /out/opengrepscan ./cmd/opengrepscan

FROM ${RUNTIME_IMAGE}
COPY --from=fetch /fetch/opengrep /usr/local/bin/opengrep
COPY --from=build --chown=0:0 --chmod=0555 /out/opengrepscan /usr/local/bin/opengrepscan
# Rules and their test files, read-only for the job's user.
COPY --from=rules --chown=0:0 --chmod=a=rX . /rules
USER 65532:65532
WORKDIR /
# For the rule tests of `make check`; scan jobs start opengrepscan.
ENTRYPOINT ["/usr/local/bin/opengrep"]
