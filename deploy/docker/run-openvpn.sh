#!/bin/bash
set -euo pipefail
# entrypoint already established the boot barrier. Do not query the gateway here:
# a publish holds its policy lock while synchronously waiting for this restart.
until test -s /var/lib/openvpn-management/server.conf; do
  sleep 1
done
exec /usr/sbin/openvpn --config /var/lib/openvpn-management/server.conf
