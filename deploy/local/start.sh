#!/bin/bash
# Local Docker demo only. Production uses the supervised systemd units in deploy/linux.
set -euo pipefail
if ! command -v openvpn >/dev/null || ! command -v nft >/dev/null || ! command -v python3 >/dev/null || ! command -v openssl >/dev/null; then
  apt-get -o Acquire::Retries=2 update -qq
  DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=2 install --no-install-recommends -y -qq nftables openvpn openssl python3
fi
install -m 0755 /demo/openvpn-admin /demo/openvpn-gateway /demo/systemctl /usr/local/bin/
install -d -m 0700 /run/openvpn-demo /var/lib/openvpn-demo
# Container process IDs do not survive a restart, but the old PID file does.
rm -f /var/lib/openvpn-demo/openvpn.pid
children=()
cleanup() {
  trap - EXIT TERM INT
  if ((${#children[@]})); then kill "${children[@]}" 2>/dev/null || true; fi
  if test -s /var/lib/openvpn-demo/openvpn.pid; then
    vpn_pid=$(cat /var/lib/openvpn-demo/openvpn.pid)
    if test "$(cat "/proc/$vpn_pid/comm" 2>/dev/null)" = openvpn; then kill "$vpn_pid" 2>/dev/null || true; fi
  fi
  wait || true
}
trap cleanup EXIT
trap 'exit 0' TERM INT
openvpn-gateway serve tun-vpn /run/openvpn-demo/gateway.sock /var/lib/openvpn-demo 127.0.0.1 > /demo/gateway.log 2>&1 &
children+=("$!")
ready=false
for ((attempt=0;attempt<50;attempt++)); do
  kill -0 "${children[0]}" || { cat /demo/gateway.log >&2; exit 1; }
  if python3 /demo/healthcheck.py --gateway-only >/dev/null 2>&1; then ready=true; break; fi
  sleep .1
done
$ready || { cat /demo/gateway.log >&2; exit 1; }
# Existing configuration must start on every container boot, without requiring a publish click.
if test -s /var/lib/openvpn-demo/server.conf; then
  openvpn --config /var/lib/openvpn-demo/server.conf --writepid /var/lib/openvpn-demo/openvpn.pid --daemon --log /var/lib/openvpn-demo/openvpn.log
fi
openvpn-admin -listen 0.0.0.0:8443 -db /demo/openvpn.db -password-file /demo/password -gateway /run/openvpn-demo/gateway.sock -tls-cert /demo/tls.crt -tls-key /demo/tls.key -web /web &
children+=("$!")
# Never leave a healthy-looking web-only container after the gateway exits.
wait -n "${children[@]}"
exit 1
