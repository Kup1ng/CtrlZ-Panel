#!/usr/bin/env bash
# The lab release of p6-ops 11.6: "the release is a lab build with the test root, the fixture catalogue and the web
# placeholder images". It is made in two parts because the root that signs a release has to grant the panel host's own keys
# (9.3), and those keys are made on the panel machine of the lab, which exists only while vmlab.sh runs:
#
#   lab-release.sh tools --out REL              the lab builds (-tags ctrlz_lab) of ctrlz-host, ctrlz and ctrlz-release, the two
#                                               scripts, and REL/ctrlz-host.sha256. Needs Go only. The vmlab job runs it first.
#   lab-release.sh build --out REL --host-pubs DIR
#                                               after `ctrlz-host keys` ran on the panel machine and DIR holds policy_key_pub and
#                                               catalog_key_pub: a fresh root over those keys, every bundle, the panel tree and
#                                               panel.ctrlz. vmlab.sh calls it inside the install-panel step.
#
# The root is a fresh one made by `ctrlz root init`, not the Node repository's committed test root: the grants must name this
# host's keys, which no committed file can, and a fresh root holds no key of the public lab seeds, so no binary needs the lab
# denylist lifted for it. Its keys stay in a work directory of the run and are never uploaded.
#
# What the build takes from REL/inputs (VMLAB_INPUTS) and does not make, because making it is product work or needs a fetch
# the owner has not been told about (fixed rule 4). Each missing piece stops the build with exit 70 and its name:
#   inputs/release-info.json         the maintainer's part of release.json (internal/release ReleaseInfo)
#   inputs/images/*.tar              release-images.sh output: every image of release.yml, with the LAB build of ctrlz/panel
#                                    (SEAM: deploy/docker/Dockerfile has no way to build with -tags ctrlz_lab) and the two web
#                                    placeholder images (SEAM: nothing builds ctrlz/web-panel and ctrlz/web-admin from
#                                    deploy/compose/web-placeholder)
#   inputs/debs/*.deb                the pinned docker debs (ctrlz-release fetch, after the owner is told) and chrony and nftables
#                                    with their closure against a clean 24.04 server image (SEAM: the apt gathering of 9.1 is not
#                                    built)
#   inputs/kinds/{filters,services,geoip}/   directories written by `ctrlz-release catalog fetch` (SEAM: no fixture catalogue
#                                    source exists; build dir refuses any other directory)
#   inputs/kinds/{unbound,os_debs}/  the .deb sets with apply-debs.sh and packages.txt (O9 puts them there)
#   inputs/kinds/{unbound-new,unbound-bad}/   a newer Unbound set, and one whose package does not start (the rollback of 11.6)
#   inputs/dnsroot/{root.zone,dns-root-data.deb}
#   inputs/prebuilt/{node,xray}      the Node repository's `ctrlz-bundle build` and `build-xray` output: the directory and, beside
#                                    it, <dir>.manifest.unsigned.json
#   inputs/reserved/{certs,images}.ctrlz   (SEAM) a file of each reserved kind, to show that its import is refused
set -Eeuo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
die() { echo "lab-release: $*" >&2; exit 1; }
seam() { echo "lab-release: missing lab input: $*" >&2; exit 70; }

cmd=${1:-}; shift || true
out=""; pubs=""
while [ $# -gt 0 ]; do
  case $1 in
    --out) out=$2; shift 2 ;;
    --host-pubs) pubs=$2; shift 2 ;;
    *) die "unknown option $1" ;;
  esac
done
[ -n "$out" ] || die "usage: lab-release.sh tools|build --out REL [--host-pubs DIR]"
mkdir -p "$out"
REL=$(cd "$out" && pwd)
INPUTS=${VMLAB_INPUTS:-$REL/inputs}

cmd_tools() {
  mkdir -p "$REL/tools"
  local v; v=$(git -C "$REPO" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
  echo "lab-$v" >"$REL/VERSION"
  ( cd "$REPO"
    export CGO_ENABLED=0 GOOS=linux GOARCH=amd64
    go build -trimpath -tags ctrlz_lab -o "$REL/ctrlz-host" ./cmd/ctrlz-host
    go build -trimpath -tags ctrlz_lab -o "$REL/tools/ctrlz" ./cmd/ctrlz
    go build -trimpath -tags ctrlz_lab -o "$REL/tools/ctrlz-release" ./cmd/ctrlz-release )
  ( cd "$REL" && sha256sum ctrlz-host >ctrlz-host.sha256 )
  cp "$REPO/scripts/install/server.sh" "$REL/server.sh"
  cp "$REPO/scripts/client/ctrlz-linux.sh" "$REL/ctrlz-linux.sh"
  echo "lab-release: tools in $REL"
}

# sign_pack DIR KEYS...: sign DIR's unsigned manifest with the keys, write DIR/manifest.json, pack to FILE.
sign_pack() { # DIR FILE KEY...
  local dir=$1 file=$2; shift 2
  local k args=()
  for k in "$@"; do args+=(--key "$k"); done
  "$REL/tools/ctrlz" root sign-manifest --root "$REL/root.json" "${args[@]}" --out "$dir/manifest.json" --i-understand-online "$dir.manifest.unsigned.json" >/dev/null
  "$REL/tools/ctrlz-release" pack --dir "$dir" --root "$REL/root.json" --out "$file" >/dev/null
}

# make_bundle KIND SRC DEST_FILE HIGHEST KEY...: build dir, sign, pack. Prints the version it made.
make_bundle() {
  local kind=$1 src=$2 dest=$3 highest=$4; shift 4
  local v
  local d="$W/build-$kind-$highest-$$"
  rm -rf "$d" "$d.manifest.unsigned.json"
  v=$("$REL/tools/ctrlz-release" build dir --kind "$kind" --from "$src" --out "$d" --highest "$highest" | sed -n 's/.*version \([0-9]*\),.*/\1/p')
  [ -n "$v" ] || die "build dir $kind printed no version"
  sign_pack "$d" "$dest" "$@"
  echo "$v"
}

cmd_build() {
  [ -n "$pubs" ] && [ -f "$pubs/policy_key_pub" ] && [ -f "$pubs/catalog_key_pub" ] || die "--host-pubs DIR must hold policy_key_pub and catalog_key_pub from ctrlz-host keys"
  [ -x "$REL/tools/ctrlz" ] && [ -x "$REL/tools/ctrlz-release" ] || die 'run lab-release.sh tools first'
  local need
  for need in release-info.json images debs kinds/filters kinds/services kinds/geoip kinds/unbound kinds/os_debs kinds/unbound-new kinds/unbound-bad \
              dnsroot/root.zone dnsroot/dns-root-data.deb prebuilt/node prebuilt/xray prebuilt/node.manifest.unsigned.json prebuilt/xray.manifest.unsigned.json; do
    [ -e "$INPUTS/$need" ] || seam "$need (see the head of lab-release.sh)"
  done
  W=$(mktemp -d "${TMPDIR:-/tmp}/vmlab-release.XXXXXX")
  trap 'rm -rf "$W"' EXIT
  mkdir -p "$W/keys" "$REL/bundles"

  # The root: three root keys, the host's policy and catalog keys, and a catalog_offline key for the data kinds.
  "$REL/tools/ctrlz" root keygen --out "$W/keys/catalog_offline.key" >/dev/null
  "$REL/tools/ctrlz" root init --out-dir "$W/root" --policy-pub "$pubs/policy_key_pub" \
    --catalog-pub "$pubs/catalog_key_pub" --catalog-pub "$W/keys/catalog_offline.key.pub" --i-understand-online >/dev/null
  cp "$W/root/root.json" "$REL/root.json"
  sha256sum "$REL/root.json" | cut -d' ' -f1 >"$REL/ROOTHASH"
  local r1="$W/root/root-1.key" r2="$W/root/root-2.key" cat="$W/keys/catalog_offline.key"
  # Root version 2 for the rotation step. The root for its refusal is a version-2 rotation too, signed by the same root keys but
  # naming a foreign policy key only: `root install` reads a rotation envelope, so a bare root.json would be refused for being
  # the wrong kind of file, which is not the refusal the step is about (P6O15-r1-3).
  "$REL/tools/ctrlz" root rotate --root "$REL/root.json" --key "$r1" --key "$r2" --out "$REL/root-2.json" --i-understand-online >/dev/null
  "$REL/tools/ctrlz" root keygen --out "$W/keys/foreign.key" >/dev/null
  "$REL/tools/ctrlz" root rotate --root "$REL/root.json" --key "$r1" --key "$r2" --policy-pub "$W/keys/foreign.key.pub" \
    --out "$REL/root-nohostkey.json" --i-understand-online >/dev/null

  # Bundles. FIRST-RUN: which kinds are signed by catalog_offline and which by two root keys is read from 9.1 and guessed here.
  local k v
  local panel_b="$W/panel-bundles"
  mkdir -p "$panel_b"
  for k in filters services geoip; do
    v=$(make_bundle "$k" "$INPUTS/kinds/$k" "$panel_b/$k-1.ctrlz" 0 "$cat")
    cp "$panel_b/$k-1.ctrlz" "$REL/bundles/$k-$v.ctrlz"
    make_bundle "$k" "$INPUTS/kinds/$k" "$REL/bundles/$k-$((v + 1)).ctrlz" "$v" "$cat" >/dev/null
  done
  "$REL/tools/ctrlz-release" build dnsroot --zone "$INPUTS/dnsroot/root.zone" --anchors-deb "$INPUTS/dnsroot/dns-root-data.deb" --out "$W/dnsroot" >/dev/null
  sign_pack "$W/dnsroot" "$panel_b/dnsroot-1.ctrlz" "$cat"
  cp "$panel_b/dnsroot-1.ctrlz" "$REL/bundles/dnsroot-1.ctrlz"
  for k in node xray; do
    rm -rf "$W/pre-$k"; cp -r "$INPUTS/prebuilt/$k" "$W/pre-$k"; cp "$INPUTS/prebuilt/$k.manifest.unsigned.json" "$W/pre-$k.manifest.unsigned.json"
    sign_pack "$W/pre-$k" "$panel_b/$k-1.ctrlz" "$r1" "$r2"
    cp "$panel_b/$k-1.ctrlz" "$REL/bundles/$k-1.ctrlz"
  done
  for k in unbound os_debs; do
    v=$(make_bundle "$k" "$INPUTS/kinds/$k" "$panel_b/$k-1.ctrlz" 0 "$r1" "$r2")
    cp "$panel_b/$k-1.ctrlz" "$REL/bundles/$k-$v.ctrlz"
  done
  v=$(make_bundle unbound "$INPUTS/kinds/unbound-new" "$REL/bundles/unbound-new.ctrlz" 99999999999999 "$r1" "$r2")
  make_bundle unbound "$INPUTS/kinds/unbound-bad" "$REL/bundles/unbound-bad.ctrlz" "$v" "$r1" "$r2" >/dev/null
  for k in certs images; do [ -f "$INPUTS/reserved/$k.ctrlz" ] && cp "$INPUTS/reserved/$k.ctrlz" "$REL/bundles/reserved-$k.ctrlz"; done

  # The panel tree. The bundles it carries are the first of each of the six kinds, which step 6 of the install imports.
  rm -rf "$W/bundles-in"; mkdir -p "$W/bundles-in"
  for k in node xray dnsroot geoip services filters; do cp "$panel_b/$k-1.ctrlz" "$W/bundles-in/$k.ctrlz"; done
  # The tree wants them named <kind>-<version>.ctrlz after their own manifest; build panel reads the manifests, so the name is
  # only a handle. FIRST-RUN: if it insists on the exact name, rename here from the printed versions.
  "$REL/tools/ctrlz-release" build panel --info "$INPUTS/release-info.json" --sources "$REPO/tools/release/sources.yaml" --repo "$REPO" \
    --units "$REPO/deploy/host/units" --host-tool "$REL/ctrlz-host" --images "$INPUTS/images" --debs "$INPUTS/debs" \
    --bundles "$W/bundles-in" --notices "${VMLAB_NOTICES:-$INPUTS/THIRD_PARTY_NOTICES}" --root "$REL/root.json" --out "$W/panel" >/dev/null
  sign_pack "$W/panel" "$REL/panel.ctrlz" "$r1" "$r2"
  echo "lab-release: panel.ctrlz in $REL"
}

case $cmd in
  tools) cmd_tools ;;
  build) cmd_build ;;
  *) die "usage: lab-release.sh tools|build --out REL [--host-pubs DIR]" ;;
esac
