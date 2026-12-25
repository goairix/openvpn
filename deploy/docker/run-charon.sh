#!/bin/bash
set -euo pipefail
# Run strongSwan's charon IKEv2 daemon in foreground so swanctl VICI (/run/charon.vici)
# is ready on demand. With no connections loaded until IPsec is enabled in the UI,
# charon stays idle and never accepts peers.
mkdir -p /run/charon /etc/swanctl/conf.d

# On container restart, reload any persisted IPsec/IKEv2 swanctl.conf once VICI is ready.
if test -s /var/lib/openvpn-management/ipsec/swanctl.conf; then
  (
    for _ in $(seq 1 50); do
      if test -S /run/charon.vici || test -S /var/run/charon.vici; then
        swanctl --load-all --file /var/lib/openvpn-management/ipsec/swanctl.conf >/dev/null 2>&1 || true
        exit 0
      fi
      sleep 0.2
    done
  ) &
fi

exec /usr/lib/ipsec/charon
