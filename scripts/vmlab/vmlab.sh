#!/usr/bin/env bash
# vmlab: the offline lab of p6-ops 11.5 and 11.6 (P6 O15).
#
#   vmlab.sh probe     print kvm=yes or kvm=no (O0's first check) and exit 0 either way
#   vmlab.sh image     fetch the Ubuntu 24.04 cloud image and check it against the sha256 given, then stop
#   vmlab.sh run       the whole lab: four KVM machines on a network with no route out, the steps of 11.6, one log directory
#
# Four machines (1.1 of the spec's 11.6): one panel (8 GiB), two nodes (1.5 GB each), one client (1 GB). They sit on a bridge
# whose only exit is the host, and the host logs and drops every packet that is not for the lab itself (net.sh). The steps
# run in the order of 11.6 (steps.sh). Everything the judge needs ends in $VMLAB_OUT as plain text files whose names and
# shapes internal/vmlab/format_test.go lists; `go test ./internal/vmlab -run TestVMLab` with CTRLZ_VMLAB=1 and
# CTRLZ_VMLAB_LOGS=$VMLAB_OUT then judges them. This script decides nothing itself.
#
# Where it runs: a GitHub-hosted Ubuntu runner with /dev/kvm (the vmlab job), or the owner's servers (O18). On a runner without
# /dev/kvm it says so and does nothing else, because TCG would be too slow for the soak and the budget (11.6).
#
# Settings (environment):
#   VMLAB_OUT            the log directory (default ./vmlab-logs)
#   VMLAB_WORK           disks, seeds, keys, state: never uploaded, holds secrets (default ./vmlab-work)
#   VMLAB_RELEASE_DIR    the lab release (scripts/vmlab/lab-release.sh): ctrlz-host, server.sh, ctrlz-linux.sh, ctrlz-probe ...
#   VMLAB_IMAGE_URL      https://cloud-images.ubuntu.com/releases/noble/release-YYYYMMDD/ubuntu-24.04-server-cloudimg-amd64.img
#                        (a dated release path; "current" is refused, so the bytes a hash names cannot move under it)
#   VMLAB_IMAGE_SHA256   64 hex digits, from the official SHA256SUMS of that release, filled by the orchestrator when it
#                        announces the fetch (fixed rule 4). Missing, a placeholder or wrong stops the run.
#   VMLAB_IMAGE_FILE     an image already on disk (the owner's servers); it is held to the same sha256
#   VMLAB_SOAK_MINUTES   default 60
#   VMLAB_KVM_DEV        default /dev/kvm (tests point it elsewhere)
#
# No secret reaches $VMLAB_OUT: passwords, tokens and TOTP seeds live in $VMLAB_WORK and in shell variables, and the file
# $VMLAB_WORK/secrets.list names every one so the judge can prove none is in a log.
set -Eeuo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
# The cloud image is a download sources.yaml does not list, so fixed rule 4 reaches it here and not only in lab-inputs.sh: `image` and
# `run` are entries of their own, and a run that skipped `lab-inputs.sh build` must still stop at the announcement.
# shellcheck source=../release-announced.sh
. "$REPO/scripts/release-announced.sh"
ANNOUNCED=${RELEASE_ANNOUNCED:-$REPO/tools/release/announced.tsv}
OUT=${VMLAB_OUT:-./vmlab-logs}
WORK=${VMLAB_WORK:-./vmlab-work}
KVM_DEV=${VMLAB_KVM_DEV:-/dev/kvm}
SOAK_MINUTES=${VMLAB_SOAK_MINUTES:-60}
IMAGE_RE='^https://cloud-images\.ubuntu\.com/releases/noble/release-[0-9]{8}/ubuntu-24\.04-server-cloudimg-amd64\.img$'

say() { printf 'vmlab: %s\n' "$*"; }
die() { printf 'vmlab: %s\n' "$*" >&2; exit 1; }

# O0's probe. The words of the refusal are the contract of the vmlab job and of internal/vmlab/script_test.go. qemu is started
# through $SUDO, so root opens the device whatever its mode: the device must exist as a character device, and it must be
# writable for the user or for root. A runner whose /dev/kvm is root:kvm 0660 until the udev rule is applied has KVM, and the
# probe must not say it has none (P6O15-r1-7). `sudo -n` so that a probe never waits for a password.
SUDO=${VMLAB_SUDO-sudo}
have_kvm() {
  [ -c "$KVM_DEV" ] || return 1
  [ -w "$KVM_DEV" ] && return 0
  [ -n "$SUDO" ] && $SUDO -n test -w "$KVM_DEV" 2>/dev/null
}
no_kvm_message() {
  if [ -c "$KVM_DEV" ]; then
    say "this runner has $KVM_DEV, but neither the user nor root can write to it, so the lab does not run here."
  else
    say "this runner has no /dev/kvm, so the lab does not run here."
  fi
  say "the script stays for O18, where it runs on the owner's servers (p6-ops 11.6). Nothing else was done."
}

cmd_probe() {
  if have_kvm; then
    echo "kvm=yes"
  else
    echo "kvm=no"
    no_kvm_message >&2
  fi
}

# The image is fetched and verified before the script changes anything on the host, so a wrong hash costs nothing.
fetch_image() {
  local url=${VMLAB_IMAGE_URL:-} want=${VMLAB_IMAGE_SHA256:-} file=${VMLAB_IMAGE_FILE:-}
  [[ $want =~ ^[0-9a-f]{64}$ ]] || die "VMLAB_IMAGE_SHA256 is not 64 lower-case hex digits (the job fills it from the official SHA256SUMS; a placeholder stops the run)"
  [[ $url =~ $IMAGE_RE ]] || die "VMLAB_IMAGE_URL must be a dated release path of cloud-images.ubuntu.com (releases/noble/release-YYYYMMDD/ubuntu-24.04-server-cloudimg-amd64.img)"
  mkdir -p "$WORK"
  local got
  local dst="$WORK/base.img"
  if [ -n "$file" ]; then
    [ -f "$file" ] && [ ! -L "$file" ] || die "VMLAB_IMAGE_FILE is not a regular file"
    got=$(sha256sum "$file" | cut -d' ' -f1)
    [ "$got" = "$want" ] || die "the sha256 does not match: the image on disk is not the one the job names, nothing was started"
    [ "$(readlink -f "$file")" = "$(readlink -f "$dst")" ] || cp -- "$file" "$dst"
    return
  fi
  if [ -f "$dst" ] && [ "$(sha256sum "$dst" | cut -d' ' -f1)" = "$want" ]; then
    say "image already in the work directory"
    return
  fi
  # Only a download is announced (fixed rule 4): the two branches above read a file that is already on disk and fetch nothing.
  # Exit 70 here, before the first byte, until the orchestrator has written the day it told the owner.
  announced_require "$ANNOUNCED" cloud-image
  rm -f "$dst" "$dst.part"
  say "fetching the Ubuntu 24.04 cloud image (amd64) from cloud-images.ubuntu.com"
  curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 --max-redirs 3 --retry 3 -o "$dst.part" "$url"
  got=$(sha256sum "$dst.part" | cut -d' ' -f1)
  if [ "$got" != "$want" ]; then
    rm -f "$dst.part"
    die "the sha256 does not match: what the server sent is not the image the job names, nothing was started"
  fi
  mv "$dst.part" "$dst"
}

cmd_image() { fetch_image; say "image ok (sha256 matches)"; }

cmd_run() {
  if ! have_kvm; then
    no_kvm_message >&2
    exit 3
  fi
  [[ $SOAK_MINUTES =~ ^[0-9]+$ ]] && [ "$SOAK_MINUTES" -ge 1 ] || die "VMLAB_SOAK_MINUTES is not a number"
  REL=${VMLAB_RELEASE_DIR:-}
  [ -n "$REL" ] && [ -d "$REL" ] || die "VMLAB_RELEASE_DIR is not a directory (scripts/vmlab/lab-release.sh makes it)"
  fetch_image
  # A release directory that lacks an input is told now, not after four machines booted.
  bash "$HERE/lab-release.sh" check --out "$REL" || exit $?
  OUT=$(mkdir -p "$OUT" && cd "$OUT" && pwd)
  WORK=$(mkdir -p "$WORK" && cd "$WORK" && pwd)
  REL=$(cd "$REL" && pwd)
  # shellcheck source=lib.sh
  . "$HERE/lib.sh"
  # shellcheck source=infra.sh
  . "$HERE/infra.sh"
  # shellcheck source=steps.sh
  . "$HERE/steps.sh"
  lab_main
}

case "${1:-}" in
  probe) cmd_probe ;;
  image) cmd_image ;;
  run) cmd_run ;;
  *) echo "usage: vmlab.sh probe|image|run (see the head of this file)" >&2; exit 2 ;;
esac
