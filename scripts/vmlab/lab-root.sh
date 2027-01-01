#!/usr/bin/env bash
# The lab's root ceremony (p6-ops 4.2, 11.6), with the release's own ctrlz-root and no other program: the first root over
# the panel host's two public keys and an offline catalog key, root version 2 for the rotation step, and a rotation that
# names no host key, which the install must refuse.
#
# One definition for both places it runs. step_install_panel runs it on the client machine, which stands for the owner's
# offline machine: no Docker, no deploy/compose/.env and no network, and no --i-understand-online, so a program that took
# that machine for a panel server would stop the run. lab-release.sh runs it on the runner for a caller that made no root
# elsewhere (the scenarios adopt and standard); the runner has a Docker socket, so it passes the option.
#
# usage: lab-root.sh TOOL HOST_PUBS_DIR OUT_DIR [--i-understand-online]
# TOOL is ctrlz-root; HOST_PUBS_DIR holds policy_key_pub and catalog_key_pub of `ctrlz-host keys`.
set -Eeuo pipefail
[ $# -eq 3 ] || [ $# -eq 4 ] || { echo "usage: lab-root.sh TOOL HOST_PUBS_DIR OUT_DIR [--i-understand-online]" >&2; exit 2; }
tool=$1 pubs=$2 out=$3
shift 3

mkdir -p "$out"
"$tool" keygen --out "$out/catalog_offline.key" "$@" >/dev/null
"$tool" init --out-dir "$out" --policy-pub "$pubs/policy_key_pub" \
  --catalog-pub "$pubs/catalog_key_pub" --catalog-pub "$out/catalog_offline.key.pub" "$@" >/dev/null
# Root version 2 for the rotation step. The root for its refusal is a version-2 rotation too, signed by the same root keys but
# naming a foreign policy key only: `root install` reads a rotation envelope, so a bare root.json would be refused for being
# the wrong kind of file, which is not the refusal the step is about (P6O15-r1-3).
"$tool" rotate --root "$out/root.json" --key "$out/root-1.key" --key "$out/root-2.key" --out "$out/root-2.json" "$@" >/dev/null
"$tool" keygen --out "$out/foreign.key" "$@" >/dev/null
"$tool" rotate --root "$out/root.json" --key "$out/root-1.key" --key "$out/root-2.key" --policy-pub "$out/foreign.key.pub" \
  --out "$out/root-nohostkey.json" "$@" >/dev/null
