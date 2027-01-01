#!/usr/bin/env bash
# The inputs of the lab release (p6-ops 11.6, 9.1), made on the vmlab job's runner and nowhere else (D69): every download of the lab is
# here or in release-debs.sh, so every one of them is behind the announcement of fixed rule 4. The release itself is made by
# lab-release.sh, which reads what this script leaves in REL/inputs.
#
#   lab-inputs.sh gate  --out REL      read the announcements and stop with exit 70 naming each download that has none; downloads nothing
#   lab-inputs.sh pins  --out REL      first fetch of every announced, unpinned file of sources.yaml: prints name, size and SHA-256 for a
#                                      reviewed edit of sources.yaml (a tool never writes a pin); stops with 70 on an unannounced one
#   lab-inputs.sh build --out REL --node-repo DIR
#                                      everything, in the order below. DIR is a checkout of the Node repository (Kup1ng/CtrlZ-Node, public)
#                                      at the commit the job pins; VMLAB_NODE_REPO is the same value, the option wins.
#   lab-inputs.sh web-deps --out REL   the deps image of the two dashboards (VMLAB_WEB=real): web.Dockerfile's deps-fresh stage, the one
#                                      step that needs the HeroUI install credential (p1-frontend 3.3). Nothing else here reads it.
#
# Settings: RELEASE_APT_IMAGE (ubuntu:24.04@sha256:<digest>, release-debs.sh; the digest below when unset), RELEASE_OS_MANIFEST_URL and
# RELEASE_OS_MANIFEST_SHA256 (the .manifest beside the cloud image, for the os set; or RELEASE_OS_MANIFEST, a file. The URL is the one
# beside VMLAB_IMAGE_URL when unset; the SHA-256 is given by the job, from the announced fetch), VMLAB_RELEASE_BIN (a built ctrlz-release; by default
# the lab build in REL/tools, which lab-release.sh tools makes), VMLAB_IMAGE_URL and VMLAB_IMAGE_SHA256 are read by vmlab.sh and
# only checked here for the announcement of the cloud image.
# VMLAB_WEB: which web-panel and web-admin images the lab release carries. `placeholder` (the default) builds web-placeholder, which
# takes seconds and is enough for the scenarios that never look at a dashboard; `real` builds the two dashboards from web.Dockerfile
# on the deps image CTRLZ_WEB_DEPS_IMAGE (default ctrlz/web-deps:ci), which must already be on this machine (`web-deps` above, or
# web-deps.Dockerfile). The scenario `base` asks for real, and its judge refuses a run whose release has the placeholder.
#
# Order of `build`: gate; the lab tools; the Node tools (ctrlz-node with -tags ctrlz_lab, because shared/netclass refuses the lab's private
# pair addresses otherwise; ctrlz-verify; ctrlz-bundle; ctrlz-probe); the Ubuntu packages (release-debs.sh); the Docker packages and Xray
# that sources.yaml pins; the root zone; the fixture catalogue; the bases of real size; the images (VMLAB_WEB); the two prebuilt
# bundles; release-info.json.
set -Eeuo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
# shellcheck source=../release-announced.sh
. "$REPO/scripts/release-announced.sh"
ANNOUNCED=${RELEASE_ANNOUNCED:-$REPO/tools/release/announced.tsv}
# The apt container of the lab is the one the CI's container tests use (ci.yml); a bump changes both.
export RELEASE_APT_IMAGE=${RELEASE_APT_IMAGE:-ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18}
# The lab's os_debs bundle goes to no server that is kept (the scenario osupgrade installs it on virtual machines of one run), so what
# an `os upgrade` could not carry does not stop it (release-os-debs.sh still prints the list). A release has no such default.
export RELEASE_OS_HELD_ACCEPTED=${RELEASE_OS_HELD_ACCEPTED:-all}
# The package list Ubuntu publishes beside the cloud image the lab boots.
if [ -z "${RELEASE_OS_MANIFEST_URL:-}" ] && [[ ${VMLAB_IMAGE_URL:-} == *.img ]]; then
  export RELEASE_OS_MANIFEST_URL=${VMLAB_IMAGE_URL%.img}.manifest
fi
SOURCES=${RELEASE_SOURCES:-$REPO/tools/release/sources.yaml}
VMLAB_WEB=${VMLAB_WEB:-placeholder}
WEB_DEPS=${CTRLZ_WEB_DEPS_IMAGE:-ctrlz/web-deps:ci}
die() { echo "lab-inputs: $*" >&2; exit 1; }
say() { echo "lab-inputs: $*" >&2; }

cmd=${1:-}; shift || true
out=""; node=${VMLAB_NODE_REPO:-}
while [ $# -gt 0 ]; do
  case $1 in
    --out) out=${2:?}; shift 2 ;;
    --node-repo) node=${2:?}; shift 2 ;;
    *) die "unknown option $1" ;;
  esac
done
[ -n "$out" ] || die "usage: lab-inputs.sh gate|pins|web-deps|build --out REL [--node-repo DIR]"
mkdir -p "$out"
REL=$(cd "$out" && pwd)
IN=$REL/inputs
BIN=${VMLAB_RELEASE_BIN:-$REL/tools/ctrlz-release}

need_release_tool() {
  [ -x "$BIN" ] || bash "$HERE/lab-release.sh" tools --out "$REL"
  [ -x "$BIN" ] || die "no ctrlz-release at $BIN"
}

# The one place that decides whether the lab may download. The names are the rows of announced.tsv that this script and the ones it
# calls use (internal/vmlab/inputs_test.go holds the two to each other), then every input of sources.yaml.
do_gate() {
  announced_require "$ANNOUNCED" cloud-image apt-image apt-debs server-manifest root-zone
  need_release_tool
  sources_require "$BIN" "$SOURCES"
}

# sources_list: the `sources` table of ctrlz-release, read once and stopped on when it cannot be read. A process substitution would
# hide the failure: an unreadable sources.yaml printed nothing, and `pins` then reported nothing to pin with exit 0.
sources_list() {
  local list
  list=$("$BIN" sources --sources "$SOURCES") || { echo "release: ctrlz-release could not read $SOURCES" >&2; exit 70; }
  [ -n "$list" ] || { echo "release: $SOURCES lists no input" >&2; exit 70; }
  printf '%s\n' "$list"
}

do_pins() {
  need_release_tool
  local list; list=$(sources_list)
  sources_require_announced_only "$list"
  local name kind state pin cache=$REL/pin-cache
  mkdir -p "$cache"
  while read -r name kind state pin; do
    [ "$kind" = file ] && [ "$pin" = unpinned ] || continue
    say "first fetch of $name, to read its size and SHA-256"
    echo "== $name"
    "$BIN" pin --sources "$SOURCES" --cache "$cache" "$name"
  done <<<"$list"
}
# `pins` is how a pin is first made, so it needs the announcement and not the pin that sources_require also asks for.
sources_require_announced_only() {
  local name kind state pin miss=0
  while read -r name kind state pin; do
    [ "$state" = announced ] || { echo "release: $name is not announced ($kind in sources.yaml, fixed rule 4)" >&2; miss=1; }
  done <<<"$1"
  [ "$miss" = 0 ] || exit 70
}

# build_go DIR OUT PKG [TAGS [LDFLAGS]]: one static linux/amd64 Go binary of a repository checkout.
build_go() {
  local dir=$1 dst=$2 pkg=$3 tags=${4:-} ldflags=${5:-}
  local args=(-trimpath)
  [ -z "$tags" ] || args+=(-tags "$tags")
  [ -z "$ldflags" ] || args+=(-ldflags "$ldflags")
  ( cd "$dir"
    export CGO_ENABLED=0 GOOS=linux GOARCH=amd64
    go build "${args[@]}" -o "$dst" "$pkg" )
}

# kind_dir NAME SETDIR APPLY_DEBS: the directory of an unbound or os_debs bundle (p6-ops 7.3): apply-debs.sh, packages.txt and debs/.
kind_dir() {
  local d=$IN/kinds/$1
  rm -rf "$d"; mkdir -p "$d/debs"
  cp "$2"/*.deb "$d/debs/"
  cp "$2/packages.txt" "$d/packages.txt"
  cp "$3" "$d/apply-debs.sh"
}

# os_sets APPLY_DEBS: the os_debs sets of the scenario osupgrade (T-360, p6-ops 11.6.1), repacked from the gathered os set and the
# panel host's own Docker packages, so nothing more is fetched. The good set is the lab's os_debs bundle itself: it holds what a
# release's would, with less, nano and two Docker packages at higher versions, so that an install of it really moves something and
# really restarts Docker on the panel host. os-bad and os-cut hold a postinst that fails and one that waits to be cut.
os_sets() {
  local stage=$IN/gather/os-lab-in
  rm -rf "$stage" "$IN/gather/os-lab"; mkdir -p "$stage"
  cp "$IN/gather/os-debs/"*.deb "$IN/debs/docker-ce.deb" "$IN/debs/containerd-io.deb" "$stage/"
  bash "$REPO/scripts/release-debs.sh" repack-os --from "$stage" --out "$IN/gather/os-lab"
  rm -rf "$stage"
  kind_dir os_debs "$IN/gather/os-lab/good" "$1"
  kind_dir os-bad "$IN/gather/os-lab/bad" "$1"
  kind_dir os-cut "$IN/gather/os-lab/cut" "$1"
}

# firstcat_bases: the four bases of real size of the scenario firstcat (p6-catalog 13.2 item 7), made-up names only, each made a
# data bundle's directory by the two steps of the night: `catalog fetch --base-only` and `catalog check --base-only`. The slug of
# the probe service is a seeded one and is read from the base into a file for the scenario; no line of this script prints it.
firstcat_bases() {
  local suffix v d=$IN/firstcat
  # The zone the lab's authority serves (faultlib.sh); the base names hosts under it.
  suffix=$(. "$HERE/faultlib.sh" && printf '%s' "$FAULT_SUFFIX")
  rm -rf "$d"; mkdir -p "$d"
  for v in held first second buildfail; do
    "$BIN" catalog fixture --real-size "$v" --seed "$REPO/migrations/seed" --suffix "$suffix" --out "$d/base-$v" >/dev/null
    "$BIN" catalog fetch --class services --base "$d/base-$v" --base-only --out "$d/$v" >/dev/null
    "$BIN" catalog check --class services --base-only --dir "$d/$v" >/dev/null
  done
  jq -er --arg n "svc.$suffix" '[.[] | select(any(.domains[]; .pattern == $n)) | .slug] | if length == 1 then .[0] else error("no one probe service") end' \
    "$d/base-first/services.json" >"$d/probe-service"
}

# node_prebuilts: the three node bundles of a lab build, from do_build's numbers and directories.
node_prebuilts() {
  local name n floor
  for name in node node-next node-up; do
    n=$v
    [ "$name" = node-next ] && n=$((v + 1))
    [ "$name" = node-up ] && n=$((v + 2))
    # min_version is the lowest version a node on this build may be taken back to (p7-admin-ops 10.3 step 4). The upgrade step
    # takes a node of release 2 back to the build of release 1 with `ctrlz-node rollback`, so node-up leaves that open. The two
    # others have no build below them in a lab.
    floor=$n
    [ "$name" != node-up ] || floor=$v
    "$nb/ctrlz-bundle" build --out "$IN/prebuilt/$name" --version "$n" --min-version "$floor" --created "$created" --expires "$expires" \
      --packaging "$node/packaging" --node-bin "$nb/ctrlz-node" --verify-bin "$nb/ctrlz-verify" --debs "$IN/gather/node-debs"
    echo "$n" >"$IN/prebuilt/$name.version"
  done
}

# The deps image of the two dashboards, as step 10a of scripts/ci-web.sh makes it. Only this function uses the HeroUI credential,
# and only for the one build that takes it as a BuildKit secret; the saved image is then searched for the value, so a value that
# reached a layer stops the run before the image is used. The value is never written out, only its length.
do_web_deps() {
  # A value set from a PowerShell pipe ends in CR or LF, which a UUID never holds. Removed by expansion, through no command.
  local v=${HEROUI_AUTH_TOKEN:-}
  v=${v//$'\r'/}
  v=${v//$'\n'/}
  [ "${#v}" = 36 ] || die "HEROUI_AUTH_TOKEN has ${#v} characters, not the 36 of a CI/CD one; the deps image cannot be built"
  export HEROUI_AUTH_TOKEN="$v"
  # Chained with &&: errexit does not hold inside a subshell before ||, and a build that failed must not end with the scan of an
  # older image under the same tag.
  ( cd "$REPO" &&
    docker build -f deploy/docker/web.Dockerfile --target deps-fresh --secret id=heroui_auth_token,env=HEROUI_AUTH_TOKEN -t "$WEB_DEPS" . &&
    docker save "$WEB_DEPS" | node scripts/ci-web-token-scan.mjs HEROUI_AUTH_TOKEN ) || die "the deps image was not built, or the install credential is in one of its layers"
  unset HEROUI_AUTH_TOKEN
}

# web_images VERSION: the real dashboards, as scripts/ci-web.sh builds them for the stack, from the deps image (no credential and no
# CDN). The published tree has neither Dana (a commercial font) nor the rules carried over from the Glass theme, so the same
# stand-ins as .github/ci/web.sh writes are put in their place for this build and removed again: Geist, from the deps image, under
# Dana's name, and an empty stylesheet. What a run proves with them is the serving of the dashboards, not their look.
web_images() {
  local app made=() version=$1
  # A name that is not on this machine would be looked up on Docker Hub by the build (web.Dockerfile), so it is asked for first.
  docker image inspect "$WEB_DEPS" >/dev/null 2>&1 || die "VMLAB_WEB=real needs the deps image $WEB_DEPS on this machine (lab-inputs.sh web-deps, or web-deps.Dockerfile)"
  trap 'rm -f "${made[@]}"' EXIT
  if [ ! -f packages/ui/fonts/DanaVF.woff2 ]; then
    mkdir -p packages/ui/fonts
    made+=(packages/ui/fonts/DanaVF.woff2)
    docker run --rm --pull never --network none --entrypoint sh "$WEB_DEPS" \
      -c 'set -- /src/node_modules/.pnpm/next@*/node_modules/next/dist/next-devtools/server/font/geist-latin.woff2; cat "$1"' >packages/ui/fonts/DanaVF.woff2
    [ "$(head -c 4 packages/ui/fonts/DanaVF.woff2)" = wOF2 ] || die "the Geist font of the deps image is not a WOFF2 file, so there is no stand-in for Dana"
  fi
  if [ ! -f packages/ui/styles/glass-carryover.css ]; then
    made+=(packages/ui/styles/glass-carryover.css)
    printf '/* Stand-in of scripts/vmlab/lab-inputs.sh: the published tree holds no copy of the HeroUI Pro rules. */\n' >packages/ui/styles/glass-carryover.css
  fi
  for app in panel admin; do
    docker build -f deploy/docker/web.Dockerfile --build-arg APP="$app" --build-arg CTRLZ_VERSION="$version" --build-arg DEPS_STAGE="$WEB_DEPS" -t "ctrlz/web-$app:$version" .
  done
  rm -f "${made[@]}"
  trap - EXIT
}

do_build() {
  do_gate
  [ -n "$node" ] && [ -f "$node/packaging/install/node.sh" ] || die "--node-repo (or VMLAB_NODE_REPO) must be a checkout of the Node repository"
  node=$(cd "$node" && pwd)
  # The commit of the Node checkout is what a run proves things about, so it goes into the log directory and the judge refuses
  # a run without one. No script names a commit. `.git` is asked for first: in a directory that is no checkout, git would
  # answer with the commit of whatever repository stands above it.
  local node_commit
  rm -f "$REL/NODE_COMMIT"
  [ -e "$node/.git" ] && node_commit=$(git -C "$node" rev-parse --verify HEAD) || die "--node-repo is not a git checkout with a commit, so the run could not say which Node it judged"
  printf '%s\n' "$node_commit" >"$REL/NODE_COMMIT"
  # Asked before anything is downloaded: a real dashboard that cannot be built would waste the whole of this.
  rm -f "$REL/WEB"
  case $VMLAB_WEB in
    placeholder) ;;
    real) docker image inspect "$WEB_DEPS" >/dev/null 2>&1 || die "VMLAB_WEB=real needs the deps image $WEB_DEPS on this machine (lab-inputs.sh web-deps, or web-deps.Dockerfile)" ;;
    *) die "VMLAB_WEB is $VMLAB_WEB, not placeholder or real" ;;
  esac
  local version; version=$(cat "$REL/VERSION")
  # The release the upgrade step goes to: the last part of the name one higher.
  local version_next="${version%.*}.$(( 10#${version##*.} + 1 ))"
  rm -rf "$IN"; mkdir -p "$IN"/{tools,debs,kinds,prebuilt,dnsroot,images,images-next,gather,cache}
  local now created expires v
  now=$(date -u +%Y%m%d%H%M); created=$(date +%s); expires=$((created + 31536000)); v=$now

  say "Node tools from ${node_commit:0:12}"
  local nb=$IN/tools
  build_go "$node" "$nb/ctrlz-node" ./cmd/ctrlz-node ctrlz_lab
  build_go "$node" "$nb/ctrlz-verify" ./cmd/ctrlz-verify
  build_go "$node" "$nb/ctrlz-bundle" ./cmd/ctrlz-bundle
  # The traffic of the L13 step: it runs on the client machine and, for the spoofed packets, on this host.
  build_go "$REPO" "$REL/l13tool" ./internal/vmlab/l13tool "" "-s -w"
  # The authority and the clients of the scenario faults (p6-ops 11.6.1), for the client machine.
  build_go "$REPO" "$REL/faulttool" ./internal/vmlab/faulttool "" "-s -w"
  # The client of the scenario adopt (p7-panel-convert 11, V): both nodes are asked every second while the panel is converted.
  build_go "$REPO" "$REL/adoptdns" ./internal/vmlab/adoptdns "" "-s -w"
  # The probe is an ordinary QUIC client: no ctrlz_lab tag, stripped, in the release directory where steps.sh (put_client_tools) reads it.
  build_go "$node" "$REL/ctrlz-probe" ./cmd/ctrlz-probe "" "-s -w"

  say "Ubuntu packages (apt, inside the pinned container)"
  bash "$REPO/scripts/release-debs.sh" gather --out "$IN/gather"
  bash "$REPO/scripts/release-debs.sh" docker --out "$IN/debs" --release-bin "$BIN" --sources "$SOURCES" --cache "$IN/cache"
  cp "$IN/gather/panel-debs/"*.deb "$IN/debs/"
  local apply=$node/packaging/install/apply-debs.sh
  [ -f "$apply" ] || die "the Node checkout has no packaging/install/apply-debs.sh"
  kind_dir unbound "$IN/gather/unbound-debs" "$apply"
  os_sets "$apply"
  # unbound-new: a real upgrade (a higher revision of the same package, installed and restarted); unbound-bad: higher still, and the
  # resolver binary cannot start, so the node has to put the set of unbound-new back.
  mkdir -p "$IN/gather/new" "$IN/gather/bad"
  bash "$REPO/scripts/release-debs.sh" repack --from "$IN/gather/unbound-debs" --out "$IN/gather/new" --revision 1
  bash "$REPO/scripts/release-debs.sh" repack --from "$IN/gather/unbound-debs" --out "$IN/gather/bad" --revision 2 --break
  kind_dir unbound-new "$IN/gather/new" "$apply"
  kind_dir unbound-bad "$IN/gather/bad" "$apply"

  say "root zone, on the day of the run"
  curl --fail --silent --show-error --proto '=https' --tlsv1.2 --max-redirs 3 --retry 3 -o "$IN/dnsroot/root.zone" https://www.internic.net/domain/root.zone
  cp "$IN/gather/node-debs/"dns-root-data_*.deb "$IN/dnsroot/dns-root-data.deb"

  say "fixture catalogue"
  local c
  local seed
  for c in filters services geoip; do
    # The services base keeps the never-proxied rows of the seed, or the panel releases no catalogue version (S11).
    seed=(); [ "$c" != services ] || seed=(--seed "$REPO/migrations/seed")
    "$BIN" catalog fixture --class "$c" --out "$IN/kinds/$c" "${seed[@]}" >/dev/null
  done
  say "the bases of real size"
  firstcat_bases

  say "Xray"
  local zip tag
  zip=$("$BIN" fetch --sources "$SOURCES" --cache "$IN/cache" xray)
  tag=$(awk '/^  - name: xray$/ { f = 1; next } f && /^    version:/ { print $2; exit }' "$SOURCES")
  [[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "sources.yaml gives no usable Xray version"
  mkdir -p "$IN/xray-unzip"
  unzip -q -o "$zip" xray LICENSE -d "$IN/xray-unzip"
  printf 'Xray-core %s, MPL-2.0, in a lab build of Ctrl Z. Not a release: THIRD_PARTY_NOTICES is not generated for a lab run.\n' "$tag" >"$IN/xray-unzip/NOTICE"

  say "images (the lab's Panel image, the web images of VMLAB_WEB=$VMLAB_WEB, then release-images.sh)"
  ( cd "$REPO"
    unset HEROUI_AUTH_TOKEN
    docker build -f deploy/docker/lab.Dockerfile -t "ctrlz/panel:$version" .
    if [ "$VMLAB_WEB" = real ]; then
      web_images "$version"
    else
      docker build -f deploy/docker/web-placeholder.Dockerfile -t "ctrlz/web-panel:$version" -t "ctrlz/web-admin:$version" .
    fi
    sh scripts/release-images.sh "$BIN" "$version" "$IN/images"
    # Release 2 is the same images under its own name: an upgrade loads them and switches the tags.
    local img
    for img in panel web-panel web-admin; do docker tag "ctrlz/$img:$version" "ctrlz/$img:$version_next"; done
    sh scripts/release-images.sh "$BIN" "$version_next" "$IN/images-next" )
  # Which web images the release holds goes to meta.env (vmlab.sh), so that a judge knows what its dashboard check looked at.
  printf '%s\n' "$VMLAB_WEB" >"$REL/WEB"

  say "prebuilt node and xray bundles (each twice: one for the panel tree, one a version higher for the import step; node a third time for release 2)"
  node_prebuilts
  local name n
  # The xray number is its own count; the same clock number keeps it above any earlier lab run.
  for name in xray xray-next; do
    n=$v; [ "$name" = xray-next ] && n=$((v + 1))
    "$nb/ctrlz-bundle" build-xray --out "$IN/prebuilt/$name" --version "$n" --min-version "$n" --created "$created" --expires "$expires" \
      --tag "$tag" --xray-bin "$IN/xray-unzip/xray" --licence "$IN/xray-unzip/LICENSE" --notice "$IN/xray-unzip/NOTICE"
    echo "$n" >"$IN/prebuilt/$name.version"
  done

  sed "s/@RELEASE@/$version/" "$HERE/release-info.lab.json" >"$IN/release-info.json"
  sed "s/@RELEASE@/$version_next/" "$HERE/release-info.lab.json" >"$IN/release-info-next.json"
  printf 'Ctrl Z lab build %s. Not a release: THIRD_PARTY_NOTICES is not generated for a lab run (p6-ops 9.1, not built).\n' "$version" >"$IN/THIRD_PARTY_NOTICES"
  say "inputs in $IN"
}

case $cmd in
  gate) do_gate ;;
  pins) do_pins ;;
  build) do_build ;;
  web-deps) do_web_deps ;;
  *) die "usage: lab-inputs.sh gate|pins|web-deps|build --out REL [--node-repo DIR]" ;;
esac
