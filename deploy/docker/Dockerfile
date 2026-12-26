ARG GO_IMAGE=golang:1.26
ARG NODE_IMAGE=node:22-bookworm-slim
ARG RUNTIME_IMAGE=debian:trixie-slim
FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS web
ARG NPM_REGISTRY
WORKDIR /src/web
COPY web/package*.json ./
RUN if [ -n "$NPM_REGISTRY" ]; then \
      npm ci --registry="$NPM_REGISTRY" --prefer-offline --no-audit --no-fund; \
    else \
      npm ci --prefer-offline --no-audit --no-fund; \
    fi
COPY web/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS backend
ARG TARGETOS=linux
ARG TARGETARCH
ARG GOPROXY
ARG BUILD_VERSION=1.2.2
ARG BUILD_COMMIT
ARG BUILD_TIME
WORKDIR /src
ENV GOTOOLCHAIN=local CGO_ENABLED=0
COPY go.mod go.sum ./
RUN GOPROXY="${GOPROXY:-https://proxy.golang.org,direct}" go mod download
COPY cmd/ cmd/
COPY internal/ internal/
COPY deploy/windows/ deploy/windows/
COPY LICENSE .git* /tmp/git-meta/
RUN commit="${BUILD_COMMIT}"; \
    if [ -z "$commit" ] && [ -f /tmp/git-meta/HEAD ]; then \
      head_val="$(tr -d '\r\n' < /tmp/git-meta/HEAD)"; \
      case "$head_val" in \
        "ref: "*) \
          ref="${head_val#ref: }"; \
          if [ -f "/tmp/git-meta/$ref" ]; then \
            commit="$(tr -d '\r\n' < "/tmp/git-meta/$ref")"; \
          elif [ -f /tmp/git-meta/packed-refs ]; then \
            commit="$(awk -v r="$ref" '$2 == r { print $1; exit }' /tmp/git-meta/packed-refs)"; \
          fi ;; \
        *) commit="$head_val" ;; \
      esac; \
    fi; \
    commit="$(printf '%s' "$commit" | cut -c1-7)"; \
    build_time="${BUILD_TIME:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"; \
    version="${BUILD_VERSION:-1.2.2}"; \
    ldflags="-s -w -X github.com/goairix/openvpn/internal/infrastructure/pkg/buildinfo.Version=${version}"; \
    if [ -n "$commit" ]; then ldflags="$ldflags -X github.com/goairix/openvpn/internal/infrastructure/pkg/buildinfo.Commit=${commit}"; fi; \
    if [ -n "$build_time" ]; then ldflags="$ldflags -X github.com/goairix/openvpn/internal/infrastructure/pkg/buildinfo.BuildTime=${build_time}"; fi; \
    GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" go build -trimpath -ldflags "$ldflags" -o /out/openvpn-admin ./cmd/openvpn-admin \
 && GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" go build -trimpath -ldflags "$ldflags" -o /out/openvpn-gateway ./cmd/openvpn-gateway

FROM ${RUNTIME_IMAGE}
ARG APT_MIRROR
ARG BUILD_VERSION=1.2.2
ARG BUILD_COMMIT=
ARG BUILD_TIME=
LABEL org.opencontainers.image.title="GoAirix OpenVPN" \
      org.opencontainers.image.description="Enterprise Zero-Trust OpenVPN, WireGuard, IPsec/IKEv2 and ZTNA management platform" \
      org.opencontainers.image.version="${BUILD_VERSION}" \
      org.opencontainers.image.revision="${BUILD_COMMIT}" \
      org.opencontainers.image.created="${BUILD_TIME}" \
      org.opencontainers.image.source="https://github.com/goairix/openvpn" \
      org.opencontainers.image.licenses="MIT"
RUN if [ -n "$APT_MIRROR" ]; then \
      mirror="${APT_MIRROR%/}"; \
      for file in /etc/apt/sources.list.d/debian.sources /etc/apt/sources.list; do \
        if [ -f "$file" ]; then \
          sed -i "s|https\?://deb\.debian\.org|$mirror|g; s|https\?://security\.debian\.org|$mirror|g" "$file"; \
        fi; \
      done; \
    fi \
 && apt-get update && apt-get install --no-install-recommends -y \
      ca-certificates openssl openvpn nftables iproute2 wireguard-tools \
      strongswan-swanctl strongswan-charon libstrongswan-standard-plugins libcharon-extra-plugins \
      python3 supervisor gosu bash procps \
 && rm -rf /var/lib/apt/lists/* \
 && printf 'charon {\n  install_routes = no\n  load_modular = yes\n}\n' > /etc/strongswan.d/z-openvpn-management.conf \
 && groupadd --gid 10001 openvpn-admin \
 && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin openvpn-admin
COPY LICENSE /usr/local/share/licenses/goairix-openvpn/LICENSE
COPY --from=backend /out/ /usr/local/bin/
COPY --from=web /src/web/dist/ /usr/local/share/openvpn-management/web/
COPY deploy/docker/*.sh deploy/docker/systemctl deploy/docker/healthcheck.py /usr/local/bin/
COPY deploy/docker/supervisord.conf /etc/openvpn-supervisord.conf
RUN chmod 0755 /usr/local/bin/*.sh /usr/local/bin/systemctl /usr/local/bin/healthcheck.py
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["admin"]
