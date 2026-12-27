#!/bin/bash
set -euo pipefail
umask 0077

prepare_postgres_dsn() {
  if test -f /run/input-secrets/pg-ca.crt && test -s /run/input-secrets/pg-ca.crt; then
    install -m 0600 -o 10001 -g 10001 /run/input-secrets/pg-ca.crt /run/admin-private/pg-ca.crt
  fi
  if test -f /run/input-secrets/db-dsn && test -s /run/input-secrets/db-dsn; then
    install -m 0600 -o 10001 -g 10001 /run/input-secrets/db-dsn /run/admin-private/db-dsn
    return
  fi
  if test -f /run/input-secrets/postgres-password && test -s /run/input-secrets/postgres-password; then
    python3 - <<'PY'
import os
from pathlib import Path
from urllib.parse import quote

password = Path('/run/input-secrets/postgres-password').read_text(encoding='utf-8').rstrip('\r\n')
if not password:
    raise SystemExit('secrets/postgres-password must not be blank')
host = os.environ.get('POSTGRES_HOST', '').strip() or 'postgres'
port = os.environ.get('POSTGRES_PORT', '').strip() or '5432'
user = os.environ.get('POSTGRES_USER', '').strip() or 'openvpn'
database = os.environ.get('POSTGRES_DB', '').strip() or 'openvpn'
sslmode = os.environ.get('POSTGRES_SSLMODE', '').strip() or 'disable'
if ':' in host and not host.startswith('['):
    host = f'[{host}]'
params = [f"sslmode={quote(sslmode, safe='')}"]
if Path('/run/admin-private/pg-ca.crt').is_file() and sslmode in ('verify-ca', 'verify-full'):
    params.append('sslrootcert=/run/admin-private/pg-ca.crt')
dsn = (
    f"postgres://{quote(user, safe='')}:{quote(password, safe='')}"
    f"@{host}:{port}/{quote(database, safe='')}?{'&'.join(params)}"
)
target = Path('/run/admin-private/db-dsn')
fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, 'w', encoding='utf-8') as handle:
    handle.write(dsn + '\n')
os.chown(target, 10001, 10001)
PY
    return
  fi
  echo 'DB_DRIVER=postgres requires nonempty secrets/db-dsn (external PostgreSQL) or secrets/postgres-password (built-in PostgreSQL)' >&2
  exit 1
}

case "${1:-}" in
  admin)
    install -d -m 0700 -o 10001 -g 10001 /var/lib/openvpn-admin /run/admin-private
    for name in admin-password tls.crt tls.key; do
      test -f "/run/input-secrets/$name" && test -s "/run/input-secrets/$name" || { echo "Missing nonempty secrets/$name" >&2; exit 1; }
      install -m 0600 -o 10001 -g 10001 "/run/input-secrets/$name" "/run/admin-private/$name"
    done
    db_driver="${DB_DRIVER:-sqlite}"
    extra_args=()
    if [ -n "${TRUSTED_PROXIES:-}" ]; then
      extra_args+=(-trusted-proxies "$TRUSTED_PROXIES")
    fi
    if [ -n "${METRICS_ADDR:-}" ]; then
      extra_args+=(-metrics-addr "$METRICS_ADDR")
    fi
    if [ -n "${HISTORY_RETENTION_DAYS:-}" ]; then
      extra_args+=(-history-retention-days "$HISTORY_RETENTION_DAYS")
    fi
    if [ "${ENABLE_SNI_MUX:-}" = "true" ] || [ "${ENABLE_SNI_MUX:-}" = "1" ]; then
      extra_args+=(-enable-sni-mux)
    fi
    if [ -n "${CLIENT_RELEASES_DIR:-}" ]; then
      extra_args+=(-client-releases-dir "$CLIENT_RELEASES_DIR")
    fi
    if test -f /run/input-secrets/encryption-key && test -s /run/input-secrets/encryption-key; then
      install -m 0600 -o 10001 -g 10001 /run/input-secrets/encryption-key /run/admin-private/encryption-key
      extra_args+=(-encryption-key-file /run/admin-private/encryption-key)
    fi
    if test -f /run/input-secrets/metrics-token && test -s /run/input-secrets/metrics-token; then
      install -m 0600 -o 10001 -g 10001 /run/input-secrets/metrics-token /run/admin-private/metrics-token
      extra_args+=(-metrics-token-file /run/admin-private/metrics-token)
    fi
    case "$db_driver" in
      sqlite)
        exec gosu 10001:10001 openvpn-admin \
          -listen 0.0.0.0:8443 -db-driver sqlite -db /var/lib/openvpn-admin/openvpn.db \
          -password-file /run/admin-private/admin-password \
          -tls-cert /run/admin-private/tls.crt -tls-key /run/admin-private/tls.key \
          -web /usr/local/share/openvpn-management/web "${extra_args[@]}"
        ;;
      postgres)
        prepare_postgres_dsn
        exec gosu 10001:10001 openvpn-admin \
          -listen 0.0.0.0:8443 -db-driver postgres -db-dsn-file /run/admin-private/db-dsn \
          -password-file /run/admin-private/admin-password \
          -tls-cert /run/admin-private/tls.crt -tls-key /run/admin-private/tls.key \
          -web /usr/local/share/openvpn-management/web "${extra_args[@]}"
        ;;
      *)
        echo "Unsupported DB_DRIVER: $db_driver (expected sqlite or postgres)" >&2
        exit 1
        ;;
    esac
    ;;
  gateway)
    : "${OPENVPN_PUBLIC_HOST:?Set VPN_PUBLIC_HOST in .env}"
    install -d -m 0700 /var/lib/openvpn-management /run/supervisor
    # Pre-create bounded tmpfs log files so both Web UI service-log viewer and `docker compose logs` see live output.
    : > /run/supervisor/openvpn.log
    : > /run/supervisor/charon.log
    chmod 0600 /run/supervisor/openvpn.log /run/supervisor/charon.log
    # Setgid keeps the socket accessible to the unprivileged API, not its PKI.
    install -d -m 2750 -o 0 -g 10001 /run/openvpn-management
    children=()
    tail_pid=""
    cleanup() {
      trap - EXIT TERM INT
      if [ -n "$tail_pid" ]; then kill "$tail_pid" 2>/dev/null || true; fi
      if ((${#children[@]})); then kill "${children[@]}" 2>/dev/null || true; fi
      wait || true
    }
    trap cleanup EXIT
    trap 'exit 0' TERM INT
    tail -n 0 -F /run/supervisor/openvpn.log /run/supervisor/charon.log 2>/dev/null &
    tail_pid="$!"
    gw_extra_args=()
    if [ -n "${EDGE_LISTEN:-}" ]; then
      gw_extra_args+=(--edge-listen "$EDGE_LISTEN")
    fi
    openvpn-gateway serve "${gw_extra_args[@]}" tun-vpn /run/openvpn-management/gateway.sock \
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
