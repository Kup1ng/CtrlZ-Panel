#!/usr/bin/env bash
# vmlab: the offline lab of p6-ops 11.5 and 11.6 (P6 O15).
#
#   vmlab.sh probe     print kvm=yes or kvm=no (O0's first check) and exit 0 either way
#   vmlab.sh image     fetch the Ubuntu 24.04 cloud image and check it against the sha256 given, then stop
#   vmlab.sh run [WORD]  one scenario from empty disks (p6-ops 11.6.1): KVM machines on a network with no route out, the
#                        scenario's steps, one log directory
#
# Scenarios. One run cannot hold every fault, because the timers of the product are real minutes and a job ends. So the word
# names one scenario; with no word it is `base`, the run of 11.6 (steps.sh). Any other word needs steps-WORD.sh beside this
# file, which says how many nodes it has (SC_NODES, SC_FREE) and holds its run_step lines in scenario_WORD; and a judge file
# that registers the same word (internal/vmlab/scenario_test.go). A word with no step file stops with exit 2.
#
# The machines: one panel (8 GiB), two or three nodes (1.5 GB each), one client (1 GB); the scenario `standard` has one panel of
# 12.5 to 13 GiB and nothing else, and ends with the word NOT RUN on a host that cannot hold it. They sit on a bridge whose only exit
# is the host, and the host logs and drops every packet that is not for the lab itself (infra.sh). Everything the judge needs
# ends in $VMLAB_OUT as plain text files whose names and shapes internal/vmlab/format_test.go and evidence_test.go list;
# `go test ./internal/vmlab -run TestVMLab` with CTRLZ_VMLAB=1, CTRLZ_VMLAB_SCENARIO=WORD and CTRLZ_VMLAB_LOGS=$VMLAB_OUT
# then judges them. This script decides nothing itself.
#
# Where it runs: a GitHub-hosted Ubuntu runner with /dev/kvm (the vmlab job), or the owner's servers (O18). On a runner without
# /dev/kvm it says so and does nothing else, because TCG would be too slow for the soak and the budget (11.6).
#
# Settings (environment):
#   VMLAB_OUT            the log directory (default ./vmlab-logs)
#   VMLAB_WORK           disks, seeds, keys, state: never uploaded, holds secrets (default ./vmlab-work). A directory of the
#                        lab's own: a run makes it 0700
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

# The scenario words this tree can run, for the refusal of any other.
scenario_words() {
  local f words=base
  for f in "$HERE"/steps-*.sh; do
    [ -f "$f" ] || continue
    f=${f##*/steps-}
    words="$words ${f%.sh}"
  done
  printf '%s' "$words"
}

cmd_run() {
  # The word is judged first, before KVM, the image and anything the host would be changed for: a mistyped word must cost
  # nothing. `${1-base}` and not `${1:-base}`: an empty word is a caller whose variable was empty, not a request for base.
  [ "$#" -le 1 ] || usage
  SCENARIO=${1-base}
  local steps=$HERE/steps.sh
  [ "$SCENARIO" = base ] || steps=$HERE/steps-$SCENARIO.sh
  if ! [[ $SCENARIO =~ ^[a-z][a-z0-9]{2,15}$ ]] || [ ! -f "$steps" ]; then
    printf 'vmlab: no scenario of that word; this tree has: %s\n' "$(scenario_words)" >&2
    exit 2
  fi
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
  # The admin's password and TOTP seed, the customers' passwords and the panel's answers are files in here, and the lab's host
  # may have other users (O18). The disks stay open to qemu, which is started as root.
  chmod 700 "$WORK"
  REL=$(cd "$REL" && pwd)
  # shellcheck source=lib.sh
  . "$HERE/lib.sh"
  # shellcheck source=infra.sh
  . "$HERE/infra.sh"
  # shellcheck source=steps.sh
  . "$HERE/steps.sh"
  # A further scenario uses the functions of steps.sh and adds its own.
  # shellcheck disable=SC1090
  [ "$SCENARIO" = base ] || . "$steps"
  lab_main
}

usage() { echo "usage: vmlab.sh probe|image|run [SCENARIO] (see the head of this file)" >&2; exit 2; }

case "${1:-}" in
  probe) cmd_probe ;;
  image) cmd_image ;;
  run) shift; cmd_run "$@" ;;
  *) usage ;;
esac
