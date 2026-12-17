#!/bin/sh
# host-setup.sh: what the runner needs before the Linux script test (spec p7-admin-ops 13.8), run once as root.
#
# The test starts its resolvers in the test process, on the two lab addresses and on the ports a real resolver has (853
# for DNS over TLS, 443 for DNS over HTTPS, 53 for the plain server that must stay silent), because the script cannot
# write another port. The addresses are put on the loopback device, so a container reaches them through its gateway, and
# the ports below 1024 are opened to the unprivileged user that runs the test. Both are gone with the runner.
set -eu

if [ "$(id -u)" != 0 ]; then
  echo "host-setup: run it as root" >&2
  exit 1
fi

primary=${CTRLZ_DISTRO_PRIMARY:-192.0.2.10}
fallback=${CTRLZ_DISTRO_FALLBACK:-192.0.2.11}

for a in "$primary" "$fallback"; do
  if ! ip -4 addr show dev lo | grep -q "inet $a/"; then
    ip addr add "$a/32" dev lo
  fi
done
sysctl -q -w net.ipv4.ip_unprivileged_port_start=0
