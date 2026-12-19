# syntax=docker/dockerfile:1
# Build context: repository root (the page uses docs/brand/favicon.svg).

# Images pinned by digest (SEC-70). Update tag and digest together.
ARG NODE_IMAGE=node:26.15.1-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e
ARG NGINX_IMAGE=nginxinc/nginx-unprivileged:1.30.6-alpine@sha256:f5116ed4606f3eb015dd4a8e28cb9b351476dc0ad4bc6e9f93b19cec130cdf03
ARG PNPM_VERSION=12.27.0

# Toolchain used by `make gen` and `make check`. Runs as the host user;
# the pnpm store lives in a named volume mounted at /cache.
FROM ${NODE_IMAGE} AS dev
ARG PNPM_VERSION
RUN npm install --global "pnpm@${PNPM_VERSION}" && mkdir -p /cache && chmod 1777 /cache
ENV HOME=/tmp \
    CI=true \
    pnpm_config_store_dir=/cache/pnpm-store
WORKDIR /src/web

FROM dev AS build
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
RUN --mount=type=cache,target=/cache/pnpm-store pnpm install --frozen-lockfile
COPY docs/brand /src/docs/brand
COPY web/ ./
RUN pnpm build

FROM ${NGINX_IMAGE} AS runtime
COPY --chmod=0444 web/nginx/nginx.conf /etc/nginx/nginx.conf
COPY --chmod=0444 web/nginx/security-headers.conf /etc/nginx/security-headers.conf
COPY --from=build /src/web/dist /usr/share/nginx/html
EXPOSE 8080
# Run nginx directly: the image's entrypoint scripts try to rewrite config,
# which a read-only root filesystem does not allow (and we do not need).
ENTRYPOINT ["nginx", "-g", "daemon off;"]
