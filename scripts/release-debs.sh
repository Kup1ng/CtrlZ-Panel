#!/bin/sh
# Gathers the .deb files of a release or of a lab build (p6-ops 9.1). Runs on the build machine, never on a server; the lab job runs
# it on a GitHub runner (D69), where the downloads are made.
#
#   release-debs.sh gather    --out DIR
#       chrony, nftables, unbound, libunbound8 and dns-root-data with their closure, fetched by apt inside a container of the pinned
#       Ubuntu 24.04 image, so apt checks the signed indexes of noble, noble-updates and noble-security and the hashes of the files.
#       DIR/panel-debs     chrony and nftables with their closure (the panel host's debs/, next to the four Docker packages)
#       DIR/node-debs      the five packages and python3.12 with their closure (ctrlz-bundle build --debs)
#       DIR/unbound-debs   unbound, libunbound8 and dns-root-data (the `unbound` bundle), with packages.txt
#       DIR/os-debs        every package of a clean 24.04 server image that was updated since 24.04, with what our bundles add
#                          (release-os-debs.sh), with packages.txt and, for an update `os upgrade` cannot install, held.txt. The gather
#                          fails on such a held update until RELEASE_OS_HELD_ACCEPTED names it (names separated by spaces, or `all`)
#       Both containers stop unless every index of the archive arrived, and unless those of noble-updates and noble-security are
#       dated within RELEASE_APT_MAX_AGE_DAYS days (14 when unset): an old, validly signed index would leave fixes out unseen.
#   release-debs.sh docker    --out DIR --release-bin BIN --sources FILE --cache DIR
#       the four Docker packages that sources.yaml pins, by `ctrlz-release fetch` (size and SHA-256 held to the pin), into DIR
#   release-debs.sh repack    --from DIR --out DIR --revision N [--break]
#       a copy of an unbound-debs set whose unbound package has a higher version (+ctrlzlabN), so the node installs it; with --break its
#       /usr/sbin/unbound exits 1, so the node must find that the resolver does not run and put the older set back (p6-ops 11.6).
#       Lab only: nothing of a release uses it.
#   release-debs.sh repack-os --from DIR --out DIR
#       the three os_debs sets of the lab scenario osupgrade, DIR/good, DIR/bad and DIR/cut, repacked from the gathered os set and the
#       two Docker packages in --from (release-os-lab.sh, which says what each holds). Lab only.
#
# The image is RELEASE_APT_IMAGE, `ubuntu:24.04@sha256:<digest>`; a tag without a digest is refused, because a tag moves.
#
# The package list of the server image is the .manifest file Ubuntu publishes beside the cloud image: either RELEASE_OS_MANIFEST, a copy
# already on disk, or RELEASE_OS_MANIFEST_URL with RELEASE_OS_MANIFEST_SHA256, fetched here and held to that hash. The container's own
# list is not it: it lacks most of what a server runs. The list gives the names; its versions do not choose the set.
#
# Every download stops with exit 70, naming the row of tools/release/announced.tsv, until the orchestrator has written the day the owner
# was told (fixed rule 4).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/.." && pwd)
# shellcheck source=release-announced.sh
. "$HERE/release-announced.sh"
ANNOUNCED=${RELEASE_ANNOUNCED:-$REPO/tools/release/announced.tsv}

die() {
	echo "release-debs: $*" >&2
	exit 1
}

cmd=${1:-}
[ $# -gt 0 ] && shift
out=""
from=""
revision=""
breakit=no
bin=""
sources=""
cache=""
while [ $# -gt 0 ]; do
	case $1 in
	--out) out=${2:?} ; shift 2 ;;
	--from) from=${2:?} ; shift 2 ;;
	--release-bin) bin=${2:?} ; shift 2 ;;
	--sources) sources=${2:?} ; shift 2 ;;
	--cache) cache=${2:?} ; shift 2 ;;
	--revision) revision=${2:?} ; shift 2 ;;
	--break) breakit=yes ; shift ;;
	*) die "unknown option $1" ;;
	esac
done
[ -n "$out" ] || die "usage: release-debs.sh gather|docker|repack|repack-os --out DIR (see the head of the file)"

image=${RELEASE_APT_IMAGE:-}
# A reference with a digest: the name, a tag and the sha256 of the index, nothing else.
check_image() {
	case $image in
	ubuntu:24.04@sha256:????????????????????????????????????????????????????????????????) ;;
	*) die "RELEASE_APT_IMAGE must be ubuntu:24.04@sha256:<digest of the index>: the build reads the same bytes whoever runs it" ;;
	esac
	case ${image#*@sha256:} in
	*[!0-9a-f]*) die "RELEASE_APT_IMAGE has a digest that is not 64 lower-case hex digits" ;;
	esac
}

# run_in_image ARG...: reads a script on standard input and runs it as root in the image, with $out mounted at /out (and $from at /from,
# read-only, when given) and no pull. The network is the default one: apt must reach the archive. The script gets the caller's
# user and group ids first, to give the files back, and then ARG....
run_in_image() {
	if [ -n "$from" ]; then
		docker run --rm --pull never -i -v "$out:/out" -v "$from:/from:ro" "$image" sh -s -- "$(id -u)" "$(id -g)" "$@"
	else
		docker run --rm --pull never -i -v "$out:/out" "$image" sh -s -- "$(id -u)" "$(id -g)" "$@"
	fi
}

# server_manifest DEST: the package list of the clean server image, from the disk or from its dated release path, checked to be one.
server_manifest() {
	if [ -n "${RELEASE_OS_MANIFEST:-}" ]; then
		cp "$RELEASE_OS_MANIFEST" "$1" || die "RELEASE_OS_MANIFEST cannot be read"
	else
		url=${RELEASE_OS_MANIFEST_URL:-}
		want=${RELEASE_OS_MANIFEST_SHA256:-}
		[ -n "$url" ] && [ -n "$want" ] || die "the os set needs the package list of the server image: set RELEASE_OS_MANIFEST, or RELEASE_OS_MANIFEST_URL and RELEASE_OS_MANIFEST_SHA256"
		announced_require "$ANNOUNCED" server-manifest
		curl --fail --silent --show-error --proto '=https' --tlsv1.2 --max-redirs 3 --retry 3 -o "$1" "$url"
		[ "$(sha256sum "$1" | cut -d' ' -f1)" = "$want" ] || die "the package list does not have the SHA-256 of RELEASE_OS_MANIFEST_SHA256"
	fi
	# Two packages every server image has and a container list does not: a wrong or cut file would quietly make a set of a few packages.
	for p in systemd openssh-server; do
		grep -q "^$p$(printf '\t')" "$1" || die "the package list is not the one of an Ubuntu server image: it names no $p"
	done
}

gather() {
	announced_require "$ANNOUNCED" apt-image apt-debs
	check_image
	# The age limit of apt_index goes to each container as the first line of its script, not into its environment. Digits only, so the
	# line can carry nothing else into a script that runs as root.
	case ${RELEASE_APT_MAX_AGE_DAYS:-} in
	*[!0-9]*) die "RELEASE_APT_MAX_AGE_DAYS is a number of days" ;;
	esac
	limit="RELEASE_APT_MAX_AGE_DAYS=${RELEASE_APT_MAX_AGE_DAYS:-}"
	list=$(mktemp)
	trap 'rm -f "$list"' EXIT
	server_manifest "$list"
	mkdir -p "$out"
	out=$(cd "$out" && pwd)
	cp "$list" "$out/os-manifest.txt"
	docker pull "$image" >/dev/null
	{ echo "$limit"; cat "$HERE/release-apt-index.sh" -; } <<'INNER' | run_in_image
set -eu
uid=$1
gid=$2
cd /out
apt_index release-debs
# A second gather into the same --out must not keep the first one's files: after an archive update the set would hold two versions
# of one package, `cp unbound_*.deb` would copy both, repack would name two files, and ctrlz-bundle would pack both.
rm -rf panel-debs node-debs unbound-debs os-debs
# fetch DIR PACKAGE...: download the packages and what they need that the image does not have; apt refuses a file whose hash is not
# in the signed index. Nothing is installed. The sandbox user is root because /out belongs to the runner's user, not to _apt.
fetch() {
	d=$1
	shift
	mkdir -p "$d/partial"
	apt-get install -y -qq --download-only --no-install-recommends -o APT::Sandbox::User=root -o Dir::Cache::archives="/out/$d" "$@" >/dev/null
	rm -rf "$d/partial" "$d/lock"
	# apt writes an epoch into the file name as %3a, which a node's layout check of a bundle refuses; dpkg reads the file, not its name.
	for f in "$d"/*%3a*.deb; do
		[ -f "$f" ] || continue
		mv "$f" "$(printf '%s' "$f" | sed 's/%3a/./g')"
	done
}
# list_set DIR: packages.txt of the set, one line per file: package, version, SHA-256 and file name, sorted. It is the record of what
# went into the bundle (the .deb files are also in the signed manifest).
list_set() {
	d=$1
	for f in "$d"/*.deb; do
		printf '%s %s %s %s\n' "$(dpkg-deb -f "$f" Package)" "$(dpkg-deb -f "$f" Version)" "$(sha256sum "$f" | cut -d' ' -f1)" "$(basename "$f")"
	done | sort >"$d/packages.txt"
}
fetch panel-debs chrony nftables
# unbound needs libpython3.12t64, which is locked to the exact version of libpython3.12-stdlib, and so is the host's own python3.12.
# Without python3.12 in the set, a host that lacks the library and is one Python update behind could take no bundle at all.
fetch node-debs chrony nftables unbound libunbound8 dns-root-data python3.12
mkdir -p unbound-debs
for p in unbound libunbound8 dns-root-data; do
	cp node-debs/"$p"_*.deb unbound-debs/
done
list_set unbound-debs
chown -R "$uid:$gid" /out
INNER
	# The os set is chosen in a container of its own: the rule is long enough to be a file that a test runs on its own. Both containers
	# start with apt_index of release-apt-index.sh: each has lists of its own, and each must hold every pocket.
	{ echo "$limit"; cat "$HERE/release-apt-index.sh" "$HERE/release-os-debs.sh"; } | run_in_image /out "${RELEASE_OS_HELD_ACCEPTED:-}"
}

fetch_docker() {
	[ -n "$bin" ] && [ -n "$sources" ] && [ -n "$cache" ] || die "docker needs --release-bin, --sources and --cache"
	sources_require "$bin" "$sources" docker-ce docker-ce-cli containerd-io docker-compose-plugin
	mkdir -p "$out" "$cache"
	for n in docker-ce docker-ce-cli containerd-io docker-compose-plugin; do
		p=$("$bin" fetch --sources "$sources" --cache "$cache" "$n") || die "the fetch of $n failed"
		# The cache names a file by its SHA-256. The builder and host-debs.sh read *.deb, so the copy gets a name that ends so.
		cp "$p" "$out/$n.deb"
	done
}

# repack writes a copy of an unbound set (--from) into --out with the unbound package given a higher version, so that the node installs it
# (apply-debs.sh skips a package whose installed version is not lower): dpkg orders 1.19.2-1ubuntu3.6+ctrlzlab1 above 1.19.2-1ubuntu3.6, and a
# higher revision above that. libunbound8 depends on the exact version of its own unbound, which the relaxed dependency lets through. With
# --break, /usr/sbin/unbound is a script that exits 1, so the resolver cannot start and the node must put the older set back. Lab only.
repack() {
	[ -n "$from" ] || die "repack needs --from"
	case $revision in
	[1-9] | [1-9][0-9]) ;;
	*) die "repack needs --revision N (1 to 99)" ;;
	esac
	check_image
	mkdir -p "$out"
	out=$(cd "$out" && pwd)
	from=$(cd "$from" && pwd)
	run_in_image "$revision" "$breakit" <<'INNER'
set -eu
uid=$1
gid=$2
revision=$3
brk=$4
work=$(mktemp -d)
src=$(ls /from/unbound_*.deb)
ver=$(dpkg-deb -f "$src" Version)
new="$ver+ctrlzlab$revision"
dpkg-deb -R "$src" "$work/pkg"
if [ "$brk" = yes ]; then
	printf '#!/bin/sh\nexit 1\n' >"$work/pkg/usr/sbin/unbound"
	chmod 0755 "$work/pkg/usr/sbin/unbound"
	if [ -f "$work/pkg/DEBIAN/md5sums" ]; then
		sum=$(md5sum "$work/pkg/usr/sbin/unbound" | cut -d' ' -f1)
		sed -i "s|^[0-9a-f]\{32\}  usr/sbin/unbound\$|$sum  usr/sbin/unbound|" "$work/pkg/DEBIAN/md5sums"
	fi
fi
sed -i "s/^Version: .*/Version: $new/" "$work/pkg/DEBIAN/control"
sed -i "s/libunbound8 (= $ver)/libunbound8 (>= $ver)/" "$work/pkg/DEBIAN/control"
dpkg-deb --root-owner-group -Zxz -b "$work/pkg" "/out/unbound_${new}_amd64.deb" >/dev/null
for f in /from/libunbound8_*.deb /from/dns-root-data_*.deb; do
	cp "$f" /out/
done
cd /out
for f in ./*.deb; do
	printf '%s %s %s %s\n' "$(dpkg-deb -f "$f" Package)" "$(dpkg-deb -f "$f" Version)" "$(sha256sum "$f" | cut -d' ' -f1)" "$(basename "$f")"
done | sort >packages.txt
chown -R "$uid:$gid" /out
INNER
}

# repack_os makes the sets of the lab scenario osupgrade. The work is in a file of its own, as release-os-debs.sh is, so that a test
# can run what it adds to a maintainer script. It reads files that are on disk already and fetches nothing.
repack_os() {
	[ -n "$from" ] || die "repack-os needs --from"
	check_image
	mkdir -p "$out"
	out=$(cd "$out" && pwd)
	from=$(cd "$from" && pwd)
	run_in_image <"$HERE/release-os-lab.sh"
}

case $cmd in
gather) gather ;;
docker) fetch_docker ;;
repack) repack ;;
repack-os) repack_os ;;
*) die "usage: release-debs.sh gather|docker|repack|repack-os --out DIR (see the head of the file)" ;;
esac
