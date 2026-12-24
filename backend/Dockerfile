# syntax=docker/dockerfile:1

# Images pinned by digest (SEC-70). Update tag and digest together.
ARG GO_IMAGE=golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

# Toolchain used by `make gen` and `make check` (code generation, tests).
# Runs as the host user; caches live in a named volume mounted at /cache.
FROM ${GO_IMAGE} AS dev
RUN mkdir -p /cache && chmod 1777 /cache
ENV GOTOOLCHAIN=local \
    GOFLAGS=-buildvcs=false \
    GOCACHE=/cache/go-build \
    GOMODCACHE=/cache/mod \
    HOME=/tmp
WORKDIR /src/backend

FROM ${GO_IMAGE} AS build
ENV GOTOOLCHAIN=local GOFLAGS=-buildvcs=false CGO_ENABLED=0
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -ldflags="-s -w" -o /out/api ./cmd/api && \
    go build -trimpath -ldflags="-s -w" -o /out/worker ./cmd/worker && \
    go build -trimpath -ldflags="-s -w" -o /out/dockerproxy ./cmd/dockerproxy && \
    go build -trimpath -ldflags="-s -w" -o /out/scopegateway ./cmd/scopegateway && \
    mkdir -p /out/uploads /out/code /out/trivy-db /out/gateway /out/control /out/scans /out/stack

FROM ${RUNTIME_IMAGE} AS runtime
COPY --from=build /out/api /out/worker /out/dockerproxy /out/scopegateway /usr/local/bin/
# Upload storage (F-003). A new named volume mounted here takes this owner
# and mode: distroless has no shell to fix them afterwards.
COPY --from=build --chown=65532:65532 --chmod=0700 /out/uploads /var/lib/whisker/uploads
# Mount point of an upload's extracted code in the extraction job: the new
# per-upload volume takes this owner, and tool jobs can read it.
COPY --from=build --chown=65532:65532 --chmod=0755 /out/code /var/lib/whisker/code
# The vulnerability database, which the worker only reads (F-005). Same owner
# as in the Trivy image: whichever container mounts the new volume first
# sets it.
COPY --from=build --chown=65532:65532 --chmod=0755 /out/trivy-db /var/lib/whisker/trivy-db
# The scope-gateway's socket, in a volume shared with the api (F-002).
COPY --from=build --chown=65532:65532 --chmod=0700 /out/gateway /run/whisker-gateway
# Its other sockets: one for the worker, and one folder for each dynamic
# scan, which only that scan's container mounts (F-007).
COPY --from=build --chown=65532:65532 --chmod=0700 /out/control /run/whisker-control
COPY --from=build --chown=65532:65532 --chmod=0700 /out/scans /run/whisker-scans
# What belongs to the stack: docker-proxy writes it, as root without
# capabilities, and the scope-gateway reads it.
COPY --from=build --chown=0:0 --chmod=0755 /out/stack /run/whisker-stack
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/api"]
