# syntax=docker/dockerfile:1

# Images pinned by digest (SEC-70). Update tag and digest together.
ARG GO_IMAGE=golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

FROM ${GO_IMAGE} AS build
ENV GOTOOLCHAIN=local GOFLAGS=-buildvcs=false CGO_ENABLED=0
WORKDIR /src
COPY go.mod *.go ./
RUN --mount=type=cache,target=/root/.cache/go-build go vet . && go build -trimpath -ldflags="-s -w" -o /shop .

FROM ${RUNTIME_IMAGE}
COPY --from=build /shop /shop
USER 65532:65532
EXPOSE 8000 8001 8443 8444
ENTRYPOINT ["/shop"]
