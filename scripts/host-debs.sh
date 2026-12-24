#!/bin/sh
# host-debs.sh DIR installs the .deb files of DIR, the debs/ of a release, with no network (p6-ops 9.3 step 3). The method is the one
# of the node's apply.sh: apt reads no package source (the lists are switched off, so there is no index to download from), a dry run
# first shows what apt would remove, and only systemd-timesyncd may go (chrony replaces it). No maintainer script starts or stops a
# service while dpkg runs: the policy-rc.d below holds them, and the install command starts Docker itself, after the firewall loads.
#
# It runs as root from the host tool under /run/ctrlz-host.lock and is not a place for anything else: no curl, no apt update, no
# remove, no purge.
set -eu
umask 022
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
export DEBIAN_FRONTEND=noninteractive

die() {
  printf 'ctrlz-install: %s\n' "$*" >&2
  exit 1
}

[ $# -eq 1 ] || die "usage: host-debs.sh DIR"
dir=$1
[ -d "$dir" ] || die "$dir is not a directory"

# Purge and AutomaticRemove are pinned off: an administrator's apt.conf.d must not turn the dry run's Remv into Purg or take
# packages the release never named.
APT_OPTS="-o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts=/dev/null -o APT::Get::Purge=false -o APT::Get::AutomaticRemove=false -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confold"

set --
for f in "$dir"/*.deb; do
  [ -f "$f" ] || die "$dir holds no .deb file"
  set -- "$@" "$f"
done

# The dry run. A package that apt would remove is a surprise unless it is systemd-timesyncd.
# shellcheck disable=SC2086
plan=$(apt-get $APT_OPTS -s -y install "$@") || die "the dry run does not resolve: the release's debs/ is not a closed set for this host"
removed=$(printf '%s\n' "$plan" | sed -n 's/^Remv \([^ ]*\).*/\1/p' | grep -vx 'systemd-timesyncd' || true)
[ -z "$removed" ] || die "the install would remove packages: $(printf '%s' "$removed" | tr '\n' ' ')"

PRC=/usr/sbin/policy-rc.d
PRC_MARK='# ctrlz-install: no service starts while the packages install'
saved=0
if [ -e "$PRC" ] || [ -L "$PRC" ]; then
  if ! grep -qF "$PRC_MARK" "$PRC" 2>/dev/null; then
    [ ! -e "$PRC.ctrlz-saved" ] || die "$PRC.ctrlz-saved exists: an earlier run stopped half way; put it back by hand"
    mv "$PRC" "$PRC.ctrlz-saved"
    saved=1
  fi
fi
printf '#!/bin/sh\n%s\nexit 101\n' "$PRC_MARK" > "$PRC"
chmod 755 "$PRC"
release_services() {
  rm -f "$PRC"
  if [ "$saved" -eq 1 ] && [ -e "$PRC.ctrlz-saved" ]; then mv "$PRC.ctrlz-saved" "$PRC"; fi
}
trap release_services EXIT INT TERM

# shellcheck disable=SC2086
apt-get $APT_OPTS -y install "$@"
