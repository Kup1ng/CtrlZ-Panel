#!/usr/bin/env bash
# The lab release of p6-ops 11.6: "the release is a lab build with the test root, the fixture catalogue and the web
# placeholder images". It is made in two parts because the root that signs a release has to grant the panel host's own keys
# (9.3), and those keys are made on the panel machine of the lab, which exists only while vmlab.sh runs:
#
#   lab-release.sh tools --out REL              the lab builds (-tags ctrlz_lab) of ctrlz-host and ctrlz-release, the two
#                                               scripts, REL/ctrlz-host.sha256, and REL/release-set, the release set as
#                                               scripts/release-set.sh makes it for a real release. Needs Go only. The vmlab
#                                               job runs it first.
#   lab-release.sh build --out REL --host-pubs DIR [--root-dir DIR]
#                                               after `ctrlz-host keys` ran on the panel machine and DIR holds policy_key_pub and
#                                               catalog_key_pub: a fresh root over those keys (or the one of --root-dir, which
#                                               lab-root.sh made on the client machine), every bundle, the panel tree,
#                                               panel.ctrlz and panel-next.ctrlz, the release the upgrade step goes to (NODE.next and
#                                               VERSION.next name what it holds). vmlab.sh calls it inside the install-panel step.
#   lab-release.sh check --out REL              stops with 70, naming the first missing piece, when lab-inputs.sh did not leave
#                                               everything the lab needs. vmlab.sh runs it before it boots a machine.
#
# The root is a fresh one, not the Node repository's committed test root: the grants must name this host's keys, which no
# committed file can, and a fresh root holds no key of the public lab seeds, so no binary needs the lab denylist lifted for
# it. Every command that touches a root key is the release set's own ctrlz-root, a product build, since that is the program a
# real owner has; lab-root.sh is the ceremony. Its keys stay in the work directory of the run and are never uploaded.
#
# What the build takes from REL/inputs (VMLAB_INPUTS). lab-inputs.sh makes all of it, on the runner, behind the announcements of
# fixed rule 4; a missing piece stops this build with exit 70 and its name:
#   inputs/release-info.json         the maintainer's part of release.json (internal/release ReleaseInfo), from release-info.lab.json
#   inputs/THIRD_PARTY_NOTICES       a lab line (the generation of notices is not built)
#   inputs/images/*.tar              release-images.sh output: every image of release.yml, the LAB build of ctrlz/panel
#                                    (deploy/docker/lab.Dockerfile) and the two web placeholder images
#   inputs/debs/*.deb                the four pinned Docker packages and chrony and nftables with their closure (release-debs.sh)
#   inputs/kinds/{filters,services,geoip}/   directories written by `ctrlz-release catalog fixture`
#   inputs/firstcat/{held,first,second,buildfail}/   the bases of real size of the scenario firstcat, each the directory of
#                                    `catalog fetch --base-only`, and inputs/firstcat/probe-service, the slug of its probe
#   inputs/kinds/{unbound,os_debs}/  the .deb sets with apply-debs.sh and packages.txt
#   inputs/kinds/{os-bad,os-cut}/    two more os_debs sets (the scenario osupgrade): a postinst that fails, and one that waits to be cut
#   inputs/kinds/{unbound-new,unbound-bad}/   a higher revision of the Unbound package, and a higher one still whose resolver exits 1 (the
#                                    rollback of 11.6)
#   inputs/dnsroot/{root.zone,dns-root-data.deb}
#   inputs/prebuilt/{node,node-next,xray,xray-next}   the Node repository's `ctrlz-bundle build` and `build-xray` output: the directory,
#                                    beside it <dir>.manifest.unsigned.json and <dir>.version (the version number of the manifest). The
#                                    -next ones are one version higher, for the import step.
#   inputs/prebuilt/node-up          a node bundle two versions higher, which only panel-next.ctrlz carries
#   inputs/release-info-next.json, inputs/images-next/*.tar   the same for release 2: the next release name, and the images under it
# The two reserved kinds (certs and images) are made here, once the root exists, by internal/vmlab/mkreserved.
# REL/firstcat/ gets the six bundle files of the scenario firstcat, its probe service and the offline key's id (p6-ops 11.6.1); see
# firstcat_bundles.
set -Eeuo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
# shellcheck source=lab-name.sh
. "$HERE/lab-name.sh"
die() { echo "lab-release: $*" >&2; exit 1; }
seam() { echo "lab-release: missing lab input: $*" >&2; exit 70; }

cmd=${1:-}; shift || true
out=""; pubs=""; rootdir=""
while [ $# -gt 0 ]; do
  case $1 in
    --out) out=$2; shift 2 ;;
    --host-pubs) pubs=$2; shift 2 ;;
    --root-dir) rootdir=$2; shift 2 ;;
    *) die "unknown option $1" ;;
  esac
done
[ -n "$out" ] || die "usage: lab-release.sh tools|build|check --out REL [--host-pubs DIR] [--root-dir DIR]"
mkdir -p "$out"
REL=$(cd "$out" && pwd)
INPUTS=${VMLAB_INPUTS:-$REL/inputs}
ROOTTOOL="$REL/release-set/ctrlz-root" # the offline root program of the release set
sign_root=""   # the root sign_pack signs and checks against when it is not the release's (the wrong-key file of firstcat)
build_extra=() # options of `build dir` beyond the ones every bundle takes (make_bundle)

cmd_tools() {
  mkdir -p "$REL/tools"
  local v; v=$(git -C "$REPO" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
  # The host orders releases by dotted decimal name (p7-admin-ops 10.2), so a lab release is 0.<days>.<hundreds of seconds> (lab-name.sh, within the three digits the builder takes); the commit is kept beside it.
  echo "$v" >"$REL/COMMIT"
  lab_release_name "$(date -u +%s)" >"$REL/VERSION"
  ( cd "$REPO"
    export CGO_ENABLED=0 GOOS=linux GOARCH=amd64
    go build -trimpath -tags ctrlz_lab -o "$REL/ctrlz-host" ./cmd/ctrlz-host
    go build -trimpath -tags ctrlz_lab -o "$REL/tools/ctrlz-release" ./cmd/ctrlz-release
    # The lab-only maker of the two reserved kinds: it is not in ctrlz-release on purpose (internal/vmlab/mkreserved).
    go build -trimpath -o "$REL/tools/mkreserved" ./internal/vmlab/mkreserved )
  ( cd "$REL" && sha256sum ctrlz-host >ctrlz-host.sha256 )
  # The release set of a real release, made by its own script, for its ctrlz-root: that one is no lab build. The lab's panel
  # gets the lab build of ctrlz-host above and not the one of this set.
  rm -rf "$REL/release-set"
  sh "$REPO/scripts/release-set.sh" "$REL/tools/ctrlz-release" "$REL/release-set"
  cp "$REPO/scripts/install/server.sh" "$REL/server.sh"
  cp "$REPO/scripts/client/ctrlz-linux.sh" "$REL/ctrlz-linux.sh"
  echo "lab-release: tools in $REL"
}

# sign_pack KIND DIR FILE KEYS...: sign DIR's unsigned manifest of KIND with the keys, write DIR/manifest.json, pack to FILE.
sign_pack() { # KIND DIR FILE KEY...
  local kind=$1 dir=$2 file=$3; shift 3
  local k args=() root=${sign_root:-$REL/root.json}
  for k in "$@"; do args+=(--key "$k"); done
  "$ROOTTOOL" sign-manifest --root "$root" --kind "$kind" "${args[@]}" --out "$dir/manifest.json" --i-understand-online "$dir.manifest.unsigned.json" >/dev/null &&
  "$REL/tools/ctrlz-release" pack --dir "$dir" --root "$root" --out "$file" >/dev/null
}

# make_bundle KIND SRC DEST_DIR HIGHEST KEY...: build dir, sign, pack to DEST_DIR/KIND-VERSION.ctrlz (the name `build panel` demands of
# a bundle: the kind and the version of its own manifest). Prints the version it made. HIGHEST is the highest version of the kind
# that is known; it must be a real clock number, because pack refuses a version dated more than a day ahead (CheckManifestFresh).
make_bundle() {
  local kind=$1 src=$2 destdir=$3 highest=$4; shift 4
  local v
  local d="$W/build-$kind-$highest-$$"
  rm -rf "$d" "$d.manifest.unsigned.json"
  v=$("$REL/tools/ctrlz-release" build dir --kind "$kind" --from "$src" --out "$d" --highest "$highest" "${build_extra[@]}" | sed -n 's/.*version \([0-9]*\),.*/\1/p')
  [ -n "$v" ] || die "build dir $kind printed no version"
  mkdir -p "$destdir"
  # `|| die`: bash switches errexit off inside the $(...) that every caller wraps this function in, so a failed sign or pack
  # would otherwise fall through to the echo and the script would go on to build four VMs on a missing file.
  sign_pack "$kind" "$d" "$destdir/$kind-$v.ctrlz" "$@" || die "sign or pack of $kind $v failed"
  echo "$v"
}

# make_named KIND SRC DEST_FILE HIGHEST KEY...: the same, to a file of the given name (unbound-new.ctrlz); prints the version.
make_named() {
  local kind=$1 src=$2 dest=$3 highest=$4; shift 4
  local v tmp="$W/named-$$"
  rm -rf "$tmp"; mkdir -p "$tmp"
  v=$(make_bundle "$kind" "$src" "$tmp" "$highest" "$@")
  mv "$tmp/$kind-$v.ctrlz" "$dest" || die "no $kind-$v.ctrlz to move to $dest"
  echo "$v"
}

# make_prebuilt NAME KIND DEST_DIR KEY...: sign and pack the Node repository's directory INPUTS/prebuilt/NAME (and its unsigned
# manifest beside it) to DEST_DIR/KIND-VERSION.ctrlz; the version is the one lab-inputs.sh wrote in NAME.version. Prints it.
make_prebuilt() {
  local name=$1 kind=$2 destdir=$3; shift 3
  local v; v=$(tr -d '[:space:]' <"$INPUTS/prebuilt/$name.version")
  [[ $v =~ ^[0-9]+$ ]] || die "prebuilt/$name.version is not a number"
  rm -rf "$W/pre-$name" "$W/pre-$name.manifest.unsigned.json"
  cp -r "$INPUTS/prebuilt/$name" "$W/pre-$name"; cp "$INPUTS/prebuilt/$name.manifest.unsigned.json" "$W/pre-$name.manifest.unsigned.json"
  mkdir -p "$destdir"
  sign_pack "$kind" "$W/pre-$name" "$destdir/$kind-$v.ctrlz" "$@" || die "sign or pack of $name failed"
  echo "$v"
}

# firstcat_bundles PUBS KEY: the files of the scenario firstcat in REL/firstcat. The four bases of real size as bundles of the
# base alone, numbered upwards in the order held, first, second, buildfail, so that a panel takes each after the one before; and
# two of `first` that no panel may take: one signed by the catalogue key of a second root, and one dated in the past. Both are
# numbered above the others, so that the key and the date are their one fault.
firstcat_bundles() {
  local name pubs=$1 key=$2 out=$REL/firstcat from=$INPUTS/firstcat v=0
  rm -rf "$out"; mkdir -p "$out"
  build_extra=(--base-only)
  for name in held first second buildfail; do
    v=$(make_named services "$from/$name" "$out/$name.ctrlz" "$v" "$key")
  done
  # The second root exists for this one file and goes with the work directory, as the first root's keys do.
  bash "$HERE/lab-root.sh" "$ROOTTOOL" "$pubs" "$W/other-root" --i-understand-online
  sign_root=$W/other-root/root.json
  v=$(make_named services "$from/first" "$out/wrong-key.ctrlz" "$v" "$W/other-root/catalog_offline.key")
  sign_root=""
  "$REL/tools/ctrlz-release" build dir --kind services --from "$from/first" --out "$W/expired-services" --highest "$v" "${build_extra[@]}" >/dev/null
  build_extra=()
  "$REL/tools/mkreserved" --expire "$W/expired-services" --root "$REL/root.json" --key "$key" --out "$out/expired.ctrlz"
  # The scenario blocks this service in its profile before the first import.
  cp "$from/probe-service" "$out/probe-service"
  # The id the judge holds the night's file to (`signed by:` of bundle verify), worked out from the public half alone.
  "$REL/tools/mkreserved" --keyid "$key.pub" --out "$out/catalog-keyid"
}

# need_inputs: everything of REL/inputs that `build` reads.
need_inputs() {
  local need
  for need in release-info.json release-info-next.json THIRD_PARTY_NOTICES images images-next debs kinds/filters kinds/services kinds/geoip kinds/unbound kinds/os_debs kinds/os-bad kinds/os-cut kinds/unbound-new kinds/unbound-bad \
              dnsroot/root.zone dnsroot/dns-root-data.deb prebuilt/node prebuilt/node-next prebuilt/node-up prebuilt/xray prebuilt/xray-next \
              prebuilt/node.version prebuilt/node-next.version prebuilt/node-up.version prebuilt/xray.version prebuilt/xray-next.version \
              prebuilt/node.manifest.unsigned.json prebuilt/node-next.manifest.unsigned.json prebuilt/node-up.manifest.unsigned.json \
              prebuilt/xray.manifest.unsigned.json prebuilt/xray-next.manifest.unsigned.json \
              firstcat/held firstcat/first firstcat/second firstcat/buildfail firstcat/probe-service; do
    [ -e "$INPUTS/$need" ] || seam "$need (see the head of lab-release.sh)"
  done
}

cmd_check() {
  need_inputs
  local f
  for f in ctrlz-host l13tool ctrlz-probe faulttool release-set/ctrlz-root release-set/ctrlz-root.sha256; do
    [ -f "$REL/$f" ] || seam "$f in the release directory"
  done
  grep -qsx '[0-9a-f]\{40\}' "$REL/NODE_COMMIT" || seam "NODE_COMMIT in the release directory (lab-inputs.sh build writes it from the Node checkout)"
}

cmd_build() {
  [ -n "$pubs" ] && [ -f "$pubs/policy_key_pub" ] && [ -f "$pubs/catalog_key_pub" ] || die "--host-pubs DIR must hold policy_key_pub and catalog_key_pub from ctrlz-host keys"
  [ -x "$ROOTTOOL" ] && [ -x "$REL/tools/ctrlz-release" ] || die 'run lab-release.sh tools first'
  need_inputs
  W=$(mktemp -d "${TMPDIR:-/tmp}/vmlab-release.XXXXXX")
  trap 'rm -rf "$W"' EXIT
  mkdir -p "$REL/bundles"

  # The root: three root keys, the host's policy and catalog keys, and a catalog_offline key for the data kinds. A caller
  # with no machine to play the offline one (the scenario adopt) has it made here, where the Docker socket needs the option.
  local f
  local keys=$rootdir
  if [ -z "$keys" ]; then
    keys="$W/root"
    bash "$HERE/lab-root.sh" "$ROOTTOOL" "$pubs" "$keys" --i-understand-online
  fi
  for f in root.json root-2.json root-nohostkey.json; do
    cp "$keys/$f" "$REL/$f"
  done
  sha256sum "$REL/root.json" | cut -d' ' -f1 >"$REL/ROOTHASH"
  local r1="$keys/root-1.key" r2="$keys/root-2.key" cat="$keys/catalog_offline.key"

  # Bundles. The roles are the ones shared/manifest.RoleFor gives: filters, services, geoip, dnsroot and certs are catalog kinds
  # (the offline catalog key signs them; the root's catalog grant holds it), every other kind is a bundle kind (two root keys).
  # Each kind is built twice where the lab imports it: the first goes into the panel tree, which step 6 of the install imports, and a
  # higher one goes to REL/bundles for the import step, because an import must raise the version (the lab waits for it to).
  local k v v2
  local tree="$W/bundles-in" more="$REL/bundles"
  rm -rf "$tree"; mkdir -p "$tree" "$more"
  # The second one is ten above and not one: after the install imported the first geoip and dnsroot bundles the panel published
  # its own signed copy of each at the next number (p6-ops 4.3), and a second file of that number is version_conflict.
  for k in filters services geoip; do
    v=$(make_bundle "$k" "$INPUTS/kinds/$k" "$tree" 0 "$cat")
    make_bundle "$k" "$INPUTS/kinds/$k" "$more" "$((v + 10))" "$cat" >/dev/null
  done
  local out1 out2
  out1=$("$REL/tools/ctrlz-release" build dnsroot --zone "$INPUTS/dnsroot/root.zone" --anchors-deb "$INPUTS/dnsroot/dns-root-data.deb" --out "$W/dnsroot")
  v=$(sed -n 's/.*version \([0-9]*\),.*/\1/p' <<<"$out1"); [ -n "$v" ] || die "build dnsroot printed no version"
  sign_pack dnsroot "$W/dnsroot" "$tree/dnsroot-$v.ctrlz" "$cat"
  out2=$("$REL/tools/ctrlz-release" build dnsroot --zone "$INPUTS/dnsroot/root.zone" --anchors-deb "$INPUTS/dnsroot/dns-root-data.deb" --out "$W/dnsroot2" --highest "$((v + 10))")
  v2=$(sed -n 's/.*version \([0-9]*\),.*/\1/p' <<<"$out2"); [ -n "$v2" ] || die "the second build dnsroot printed no version"
  sign_pack dnsroot "$W/dnsroot2" "$more/dnsroot-$v2.ctrlz" "$cat"
  make_prebuilt node node "$tree" "$r1" "$r2" >/dev/null
  make_prebuilt node-next node "$more" "$r1" "$r2" >/dev/null
  make_prebuilt xray xray "$tree" "$r1" "$r2" >/dev/null
  make_prebuilt xray-next xray "$more" "$r1" "$r2" >/dev/null
  # The node the scenario adopt enrols on the old panel: the build of the live nodes under this root, when that scenario made one.
  rm -rf "$REL/old-node"
  if [ -d "$INPUTS/prebuilt/node-old" ]; then make_prebuilt node-old node "$REL/old-node" "$r1" "$r2" >/dev/null; fi
  # The three os sets of the scenario osupgrade, each one version above the one before: a node or the panel host that took one can
  # be given the next, and the panel accepts an import only of a higher version.
  local vos vbad vcut
  vos=$(make_bundle os_debs "$INPUTS/kinds/os_debs" "$more" 0 "$r1" "$r2")
  vbad=$(make_named os_debs "$INPUTS/kinds/os-bad" "$more/os-bad.ctrlz" "$vos" "$r1" "$r2")
  vcut=$(make_named os_debs "$INPUTS/kinds/os-cut" "$more/os-cut.ctrlz" "$vbad" "$r1" "$r2")
  # The three numbers, which the scenario types into `upgrade os` and holds the installed numbers to.
  printf 'good\t%s\nbad\t%s\ncut\t%s\n' "$vos" "$vbad" "$vcut" >"$more/os-versions.tsv"
  local vu vn
  vu=$(make_bundle unbound "$INPUTS/kinds/unbound" "$more" 0 "$r1" "$r2")
  # unbound-new and unbound-bad are each one version above the one before, and a clock number: the node installs a higher
  # version only, and the upgrade step wants unbound-bad to come after unbound-new.
  vn=$(make_named unbound "$INPUTS/kinds/unbound-new" "$more/unbound-new.ctrlz" "$vu" "$r1" "$r2")
  make_named unbound "$INPUTS/kinds/unbound-bad" "$more/unbound-bad.ctrlz" "$vn" "$r1" "$r2" >/dev/null
  # certs and images are reserved kinds (p6-ops 1.2): the product builder refuses to make them, so the lab's own maker signs a file of
  # each with the lab root, and the panel's answer on import is its own kind rule.
  rm -f "$more/reserved-certs.ctrlz" "$more/reserved-images.ctrlz"
  "$REL/tools/mkreserved" --kind certs --root "$REL/root.json" --key "$cat" --out "$more/reserved-certs.ctrlz"
  "$REL/tools/mkreserved" --kind images --root "$REL/root.json" --key "$r1" --key "$r2" --out "$more/reserved-images.ctrlz"
  firstcat_bundles "$pubs" "$cat"

  # The panel tree carries the first of each of the six kinds, which step 6 of the install imports.
  local built first
  built=$(build_panel release-info.json images "$tree" "$W/panel")
  first=$(sed -n 's/.*version \([0-9]*\),.*/\1/p' <<<"$built"); [ -n "$first" ] || die "build panel printed no version"
  sign_pack panel "$W/panel" "$REL/panel.ctrlz" "$r1" "$r2"

  # Release 2, for the upgrade step: the same content under the next release name, with a node bundle that no node runs yet. Its
  # manifest is above the first one, and its floor is the first one, so the rollback to the first stays open.
  local tree_next node_up
  tree_next="$W/bundles-next"
  rm -rf "$tree_next"; cp -r "$tree" "$tree_next"; rm -f "$tree_next"/node-*.ctrlz
  node_up=$(make_prebuilt node-up node "$tree_next" "$r1" "$r2")
  build_panel release-info-next.json images-next "$tree_next" "$W/panel-next" --highest "$first" --min-version "$first" >/dev/null
  sign_pack panel "$W/panel-next" "$REL/panel-next.ctrlz" "$r1" "$r2"
  echo "$node_up" >"$REL/NODE.next"
  sed -n 's/.*"release": *"\([^"]*\)".*/\1/p' "$INPUTS/release-info-next.json" >"$REL/VERSION.next"
  echo "lab-release: panel.ctrlz and panel-next.ctrlz in $REL"
}

# build_panel INFO IMAGES BUNDLES OUT [OPTIONS]: `build panel` over the inputs that both releases share; prints what it printed.
build_panel() {
  local info=$1 images=$2 bundles=$3 dir=$4; shift 4
  "$REL/tools/ctrlz-release" build panel --info "$INPUTS/$info" --sources "$REPO/tools/release/sources.yaml" --repo "$REPO" \
    --units "$REPO/deploy/host/units" --host-tool "$REL/ctrlz-host" --images "$INPUTS/$images" --debs "$INPUTS/debs" \
    --bundles "$bundles" --notices "${VMLAB_NOTICES:-$INPUTS/THIRD_PARTY_NOTICES}" --root "$REL/root.json" --out "$dir" "$@"
}

case $cmd in
  tools) cmd_tools ;;
  build) cmd_build ;;
  check) cmd_check ;;
  *) die "usage: lab-release.sh tools|build|check --out REL [--host-pubs DIR] [--root-dir DIR]" ;;
esac
