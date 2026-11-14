#!/bin/bash
set -euo pipefail
umask 0077
case "${1:-}" in
  admin)
    install -d -m 0700 -o 10001 -g 10001 /var/lib/openvpn-admin /run/admin-private
    for name in admin-password tls.crt tls.key; do
      test -s "/run/input-secrets/$name" || { echo "Missing nonempty secrets/$name" >&2; exit 1; }
      install -m 0600 -o 10001 -g 10001 "/run/input-secrets/$name" "/run/admin-private/$name"
    done
    exec gosu 10001:10001 openvpn-admin \
      -listen 0.0.0.0:8443 -db /var/lib/openvpn-admin/openvpn.db \
      -password-file /run/admin-private/admin-password \
      -tls-cert /run/admin-private/tls.crt -tls-key /run/admin-private/tls.key \
      -web /usr/local/share/openvpn-management/web
    ;;
  gateway)
    : "${OPENVPN_PUBLIC_HOST:?Set VPN_PUBLIC_HOST in .env}"
    install -d -m 0700 /var/lib/openvpn-management /run/supervisor
    # Setgid keeps the socket accessible to the unprivileged API, not its PKI.
    install -d -m 2750 -o 0 -g 10001 /run/openvpn-management
    children=()
    cleanup() {
      trap - EXIT TERM INT
      if ((${#children[@]})); then kill "${children[@]}" 2>/dev/null || true; fi
      wait || true
    }
    trap cleanup EXIT
    trap 'exit 0' TERM INT
    openvpn-gateway serve tun-vpn /run/openvpn-management/gateway.sock \
      /var/lib/openvpn-management "$OPENVPN_PUBLIC_HOST" &
    children+=("$!")
    ready=false
    for ((attempt=0;attempt<50;attempt++)); do
      kill -0 "${children[0]}" || exit 1
      if healthcheck.py socket >/dev/null 2>&1; then ready=true; break; fi
      sleep .1
    done
    $ready || { echo 'Gateway startup barrier unavailable' >&2; exit 1; }
    supervisord -n -c /etc/openvpn-supervisord.conf &
    children+=("$!")
    # Exit the whole gateway if either the publisher or process supervisor dies.
    wait -n "${children[@]}" || true
    exit 1
    ;;
  *) echo 'Expected admin or gateway' >&2; exit 2 ;;
esac
