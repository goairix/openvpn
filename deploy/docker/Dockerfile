ARG GO_IMAGE=golang:1.26.10
ARG NODE_IMAGE=node:22-bookworm-slim
ARG RUNTIME_IMAGE=debian:trixie-slim
FROM ${NODE_IMAGE} AS web
WORKDIR /src/web
COPY web/package*.json ./
RUN npm ci --prefer-offline --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM ${GO_IMAGE} AS backend
WORKDIR /src
ENV GOTOOLCHAIN=local CGO_ENABLED=0
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ cmd/
COPY internal/ internal/
COPY deploy/windows/ deploy/windows/
RUN go build -trimpath -o /out/openvpn-admin ./cmd/openvpn-admin \
 && go build -trimpath -o /out/openvpn-gateway ./cmd/openvpn-gateway

FROM ${RUNTIME_IMAGE}
LABEL org.opencontainers.image.title="GoAirix OpenVPN" \
      org.opencontainers.image.source="https://github.com/goairix/openvpn" \
      org.opencontainers.image.licenses="MIT"
RUN apt-get update && apt-get install --no-install-recommends -y \
      ca-certificates openssl openvpn nftables iproute2 wireguard-tools \
      python3 supervisor gosu bash procps \
 && rm -rf /var/lib/apt/lists/* \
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
