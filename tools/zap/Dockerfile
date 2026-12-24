# syntax=docker/dockerfile:1

# ZAP image built by the project (F-007, SEC-70). It starts from the official
# image, pinned by digest, and keeps only what a scan job runs: ZAP, the
# add-ons listed below, Java and Firefox. Compilers, Python, Git, the desktop
# tools and the other add-ons are left out. See tools/README.md to upgrade.

# Images pinned by digest (SEC-70). Update tag and digest together.
ARG GO_IMAGE=golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50
# ZAP_VERSION and ZAP_IMAGE change together.
ARG ZAP_VERSION=2.17.1
ARG ZAP_IMAGE=ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c

FROM ${ZAP_IMAGE} AS zap
ARG ZAP_VERSION
USER 0
# callhome is there because ZAP does not start without it. It is told to be
# silent, and a scan job has no network anyway. The browser's driver comes out
# of its add-on, because a job cannot run files from its /tmp.
RUN set -eu; \
    newest() { ls /zap/plugin/"$1"-*.zap | sort -V | tail -1; }; \
    mkdir -p /keep/plugin; \
    for addon in ascanrules callhome commonlib database domxss network oast \
        pscan pscanrules retire selenium spider spiderAjax; do \
      cp "$(newest "$addon")" /keep/plugin/; \
    done; \
    case "$(dpkg --print-architecture)" in amd64) dir=64 ;; arm64) dir=arm64 ;; *) exit 1 ;; esac; \
    unzip -q -j "$(newest webdriverlinux)" "webdriver/linux/$dir/geckodriver" -d /keep; \
    cd /zap; cp -R db lang lib license xml /keep/; cp "zap-${ZAP_VERSION}.jar" /keep/zap.jar; \
    ln -s "$(dirname "$(dirname "$(readlink -f "$(command -v java)")")")" /usr/lib/jvm/zap; \
    rm -rf /zap /home/* /root/* /opt/* /var/cache /var/lib/apt /var/lib/dpkg /etc/apt \
      /usr/local/bin/* /usr/local/lib/* /usr/lib/gcc /usr/libexec /usr/lib/git-core /usr/lib/python3* \
      /usr/lib/jvm/*/jmods /usr/share/doc /usr/share/man /usr/share/icons /usr/share/perl* /usr/share/poppler; \
    find /usr/lib -name '*.a' -delete; \
    cd /usr/bin; rm -f apt* c89* c99* cpp* curl dpkg* g++* gcc* git* jq ld* make perl* pip* pydoc* python* \
      scp sftp ssh* unzip wget x11vnc* x86_64-linux-gnu-* aarch64-linux-gnu-* Xvfb; \
    find / -xdev -perm /6000 -type f -exec chmod a-s {} +; \
    mv /keep /zap; chmod -R a=rX,u+w /zap; mv /zap/geckodriver /usr/local/bin/; chmod 0555 /usr/local/bin/geckodriver

FROM ${GO_IMAGE} AS build
ENV GOTOOLCHAIN=local GOFLAGS=-buildvcs=false CGO_ENABLED=0
WORKDIR /src
COPY --from=backend go.mod go.sum ./
COPY --from=backend cmd/zapdriver ./cmd/zapdriver
COPY --from=backend internal ./internal
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -ldflags="-s -w" -o /out/zapdriver ./cmd/zapdriver

# In one layer, so that what was left out is not in the image either.
FROM scratch
COPY --from=zap / /
COPY --from=build --chown=0:0 --chmod=0555 /out/zapdriver /usr/local/bin/zapdriver
ENV PATH=/usr/local/bin:/usr/bin:/bin HOME=/tmp LANG=C.UTF-8 LC_ALL=C.UTF-8
USER 65532:65532
WORKDIR /tmp
ENTRYPOINT ["/usr/local/bin/zapdriver"]
