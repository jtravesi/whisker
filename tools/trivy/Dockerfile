# syntax=docker/dockerfile:1

# Trivy image built by the project (F-005, F-006, SEC-70, SEC-74). The
# official image is pinned by digest and its Cosign signature is verified
# against the exact identity of Trivy's release workflow; only its static
# binary is copied, onto a base with no shell. The same image runs the scan
# jobs and the trivy-db service, which keeps the vulnerability database up
# to date. See tools/README.md to upgrade.

# Images pinned by digest (SEC-70). Update tag and digest together.
ARG GO_IMAGE=golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50
ARG COSIGN_IMAGE=ghcr.io/sigstore/cosign/cosign:v3.1.7@sha256:14c59b6bf8c81a92558aef3628978860e0ca4997797cff8d1bb363d61266134d
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
# TRIVY_VERSION and TRIVY_IMAGE change together.
ARG TRIVY_VERSION=0.77.0
ARG TRIVY_IMAGE=ghcr.io/aquasecurity/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36

FROM ${COSIGN_IMAGE} AS cosign

FROM ${TRIVY_IMAGE} AS trivy

# The binary leaves this stage only if the signature is valid.
FROM ${GO_IMAGE} AS verify
ARG TRIVY_VERSION
ARG TRIVY_IMAGE
COPY --from=cosign /ko-app/cosign /usr/local/bin/cosign
RUN cosign verify \
      --certificate-identity "https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v${TRIVY_VERSION}" \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com \
      "${TRIVY_IMAGE}" >/dev/null
COPY --from=trivy /usr/local/bin/trivy /verified/trivy

# The built-in secret rules of this version, from its source: the build
# fails if taxonomy/trivy-secrets.json does not map one of them (F-006). IDs
# nested deeper belong to exceptions, not to rules.
FROM ${GO_IMAGE} AS rules
ARG TRIVY_VERSION
ARG TRIVY_RULES_SHA256=7f32f75783a8eafee0a1e51c08e39cf639d0914467faa96ba52fe8a52968cb34
WORKDIR /rules
COPY --from=taxonomy trivy-secrets.json .
RUN set -eu; \
    curl -fsSL --proto '=https' --tlsv1.2 -o rules.go \
      "https://raw.githubusercontent.com/aquasecurity/trivy/v${TRIVY_VERSION}/pkg/fanal/secret/builtin-rules.go"; \
    echo "${TRIVY_RULES_SHA256}  rules.go" | sha256sum -c -; \
    sed -nE 's/^\t\tID:[[:space:]]+"([^"]+)",$/\1/p' rules.go | sort -u > builtin; \
    sed -nE 's/^[[:space:]]*\{"id": "([^"]+)".*/\1/p' trivy-secrets.json | sort -u > mapped; \
    test -s builtin; \
    if ! diff builtin mapped; then echo "taxonomy/trivy-secrets.json does not match the built-in rules" >&2; exit 1; fi

FROM ${GO_IMAGE} AS build
ENV GOTOOLCHAIN=local GOFLAGS=-buildvcs=false CGO_ENABLED=0
WORKDIR /src
COPY --from=backend go.mod go.sum ./
COPY --from=backend cmd/trivydb ./cmd/trivydb
COPY --from=backend internal ./internal
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -ldflags="-s -w" -o /out/trivydb ./cmd/trivydb && \
    mkdir -p /out/trivy-db

FROM ${RUNTIME_IMAGE}
COPY --from=verify --chown=0:0 --chmod=0555 /verified/trivy /usr/local/bin/trivy
COPY --from=build --chown=0:0 --chmod=0555 /out/trivydb /usr/local/bin/trivydb
COPY --from=rules --chown=0:0 --chmod=a=rX /rules/builtin /etc/trivy/secret-rules.txt
COPY --chown=0:0 --chmod=a=rX secret.yaml /etc/trivy/secret.yaml
# Database storage of the trivy-db service: a new volume takes this owner.
# Readable by all, so scan jobs can mount it read-only.
COPY --from=build --chown=65532:65532 --chmod=0755 /out/trivy-db /var/lib/whisker/trivy-db
USER 65532:65532
WORKDIR /
ENTRYPOINT ["/usr/local/bin/trivy"]
