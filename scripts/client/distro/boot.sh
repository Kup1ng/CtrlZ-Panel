#!/bin/sh
# boot.sh <family> <init>: the entrypoint of a distribution container of the Linux script test (spec p7-admin-ops 13.8).
#
# It runs inside the container, as the first process, before systemd exists there: it installs what a real client machine
# has (systemd with its resolver, the CA tools, openssl and the distribution's own dnscrypt-proxy), and then becomes
# systemd by exec, so systemd is process 1 and the machine boots as a real one. This is the only part of the test that
# fetches anything, and it fetches packages from the distribution's own mirrors; the script under test downloads nothing.
#
# A package that fails to install ends the container and the harness reads the log. The one exception is a Debian release whose
# index has no dnscrypt-proxy at all (Debian 12 has none: packages.debian.org lists it for trixie and sid only): apt-get install
# would end the container with "Unable to locate package" and no scenario could run, so the package is left out and the test
# compares what is installed with the row of distros.json (no_dnscrypt), which fails when the two disagree. A package that the
# index has and that fails to install is still a finding.
set -eu

family=$1
init=$2

case $family in
  debian)
    apt-get update -q
    pkgs="systemd systemd-sysv dbus ca-certificates openssl iproute2 procps"
    if apt-cache show dnscrypt-proxy >/dev/null 2>&1; then
      pkgs="$pkgs dnscrypt-proxy"
    else
      echo "boot: this release has no dnscrypt-proxy package"
    fi
    # systemd-resolved is its own package on newer releases and part of systemd on older ones.
    if apt-cache show systemd-resolved >/dev/null 2>&1; then
      pkgs="$pkgs systemd-resolved"
    fi
    apt-get install -y -q --no-install-recommends $pkgs
    ;;
  fedora)
    dnf -y -q --setopt=install_weak_deps=False install systemd dbus-daemon ca-certificates openssl dnscrypt-proxy iproute procps-ng
    # Split off systemd on newer releases; where it is still part of systemd the install says so and the harness finds
    # the unit anyway.
    dnf -y -q --setopt=install_weak_deps=False install systemd-resolved || echo "boot: no separate systemd-resolved package"
    # A real Fedora machine has its system bus running: resolvectl of systemd 259 (Fedora 44) talks to systemd-resolved over it
    # ("sd_bus_open_system: No such file or directory" in the first red run, run 50591749960: the container had no bus socket at
    # all). The units are enabled here, offline, before systemd is process 1; prepare() in machine_test.go
    # then insists on a working resolvectl and starts the bus when it is still down.
    systemctl enable dbus.socket dbus-daemon.service || echo "boot: could not enable the system bus units"
    ;;
  *)
    echo "boot: unknown family $family" >&2
    exit 2
    ;;
esac

# The package's own service would start at boot, fetch resolver lists from the internet and listen on a loopback address;
# the test judges what the script writes, so the package's units stay off.
for u in dnscrypt-proxy.service dnscrypt-proxy.socket dnscrypt-proxy-resolvconf.service; do
  ln -sf /dev/null "/etc/systemd/system/$u"
done

exec "$init"
