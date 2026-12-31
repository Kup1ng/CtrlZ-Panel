#!/bin/sh
# release-os-lab.sh UID GID: the three os_debs sets of the lab scenario osupgrade (p6-ops 11.6.1; T-360), repacked from packages the lab
# already holds, so nothing new is downloaded. release-debs.sh repack-os runs it inside the pinned Ubuntu 24.04 container, with /from
# read-only and /out writable. Lab only: nothing of a release uses it.
#
#   /from/*.deb   the gathered os set, with docker-ce and containerd.io of the panel host's debs/
#   /out/good     every package of /from, with less, nano, docker-ce and containerd.io at VERSION+ctrlzlab1. Something always moves,
#                 whatever the archive holds that day. A node has no Docker and `os` installs no new package, so those two stay out there
#   /out/bad      less (+ctrlzlab2), whose postinst fails while /etc/ctrlzlab-ready is missing, and nano (+ctrlzlab2), which needs
#                 that less and so stays unpacked behind it. No Docker package: a failed update without one must not touch the panel
#   /out/cut      less, nano, containerd.io and docker-ce (+ctrlzlab3). The postinst of less and of containerd.io writes
#                 /run/ctrlzlab-held.PKG and waits, at most 300 s, while /run/ctrlzlab-hold.PKG exists: a moment to cut the power that
#                 dpkg's own state shows (half-configured). /run is empty after a boot, so the repair does not wait
#
# less and nano are the packages that fail and wait because the server image has them and nothing of the product uses them while it
# runs. The rest of each original postinst stays after the added lines, so Docker's own script restarts its daemon as in a real update.
#
#   release-os-lab.sh preamble fail|hold PKG    prints the lines that postinst of PKG gets, for the test that runs them in sh
set -eu

fail() {
	echo "repack-os: $*" >&2
	exit 1
}

# preamble fail|hold PKG: the lines added after the first line of the postinst of PKG. They act on `configure` alone: a postinst is also
# run to unwind a failure, and that run must neither fail nor wait.
preamble() {
	case $1 in
	fail)
		cat <<EOF
# ctrlzlab: added by repack-os. A fault that only a repair of the host ends.
if [ "\$1" = configure ] && [ ! -e /etc/ctrlzlab-ready ]; then
	echo "ctrlzlab: the postinst of $2 fails while /etc/ctrlzlab-ready is missing: create it, then run the upgrade again with --repair" >&2
	exit 1
fi
EOF
		;;
	hold)
		cat <<EOF
# ctrlzlab: added by repack-os. A moment to cut the power: dpkg holds this package half-configured while this waits.
if [ "\$1" = configure ]; then
	: >/run/ctrlzlab-held.$2
	ctrlzlab_waited=0
	while [ -e /run/ctrlzlab-hold.$2 ] && [ "\$ctrlzlab_waited" -lt 300 ]; do
		sleep 1
		ctrlzlab_waited=\$((ctrlzlab_waited + 1))
	done
fi
EOF
		;;
	*) fail "there is no preamble $1" ;;
	esac
}

if [ "${1:-}" = preamble ]; then
	[ $# -eq 3 ] || fail "usage: release-os-lab.sh preamble fail|hold PKG"
	preamble "$2" "$3"
	exit 0
fi

uid=$1
gid=$2
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The names of the packages are read from the files and not from their names, which apt and `ctrlz-release fetch` choose.
: >"$work/index"
for f in /from/*.deb; do
	[ -f "$f" ] || fail "the input holds no package"
	p=$(dpkg-deb -f "$f" Package) || fail "$f cannot be read"
	printf '%s %s\n' "$p" "$f" >>"$work/index"
done
# source_of PKG: the one file of that package. All four are asked for before anything is written, so a lab build that lacks one stops
# here by name and before a machine boots.
source_of() {
	awk -v p="$1" '$1 == p { print $2 }' "$work/index"
}
for p in less nano docker-ce containerd.io; do
	n=$(source_of "$p" | wc -l)
	[ "$n" -eq 1 ] || fail "the input holds $n files of $p, and the sets need exactly one"
done

# new_version PKG REVISION: above the version of the input, as dpkg orders it, and above every lower revision.
new_version() {
	v=$(dpkg-deb -f "$(source_of "$1")" Version) || fail "the version of $1 cannot be read"
	printf '%s+ctrlzlab%s' "$v" "$2"
}

# repack PKG REVISION DIR PREAMBLE NEED: one file of PKG at the new version into DIR. PREAMBLE is none, fail or hold; NEED is one
# more dependency, or empty.
repack() {
	src=$(source_of "$1")
	new=$(new_version "$1" "$2")
	rm -rf "$work/pkg"
	dpkg-deb -R "$src" "$work/pkg" || fail "$1 cannot be unpacked"
	control=$work/pkg/DEBIAN/control
	sed -i "s|^Version: .*|Version: $new|" "$control"
	if [ -n "$5" ]; then
		# Put in front, so that a Depends field folded over several lines stays whole.
		if grep -q '^Depends: ' "$control"; then
			sed -i "s|^Depends: |Depends: $5, |" "$control"
		else
			sed -i "/^Version: /a Depends: $5" "$control"
		fi
	fi
	if [ "$4" != none ]; then
		script=$work/pkg/DEBIAN/postinst
		[ -f "$script" ] || printf '#!/bin/sh\n' >"$script"
		first=$(head -n 1 "$script")
		printf '%s\n' "$first" | grep -Eq '^#![[:space:]]*(/usr)?/bin/(sh|bash|dash)([[:space:]].*)?$' ||
			fail "the postinst of $1 is not a shell script that lines can be added to: it starts with $first"
		{
			printf '%s\n' "$first"
			preamble "$4" "$1"
			tail -n +2 "$script"
		} >"$work/postinst"
		cp "$work/postinst" "$script"
		chmod 0755 "$script"
	fi
	# The epoch stays in the version and out of the file name: a node refuses a set with a colon in one (its layout check of debs/).
	arch=$(dpkg-deb -f "$src" Architecture)
	dpkg-deb --root-owner-group -Zxz -z1 -b "$work/pkg" "$3/${1}_${new#*:}_${arch}.deb" >/dev/null || fail "$1 cannot be packed"
}

# list_set DIR: packages.txt of the set, in the form release-debs.sh writes for a gathered one.
list_set() {
	(
		cd "$1"
		for f in *.deb; do
			printf '%s %s %s %s\n' "$(dpkg-deb -f "$f" Package)" "$(dpkg-deb -f "$f" Version)" "$(sha256sum "$f" | cut -d' ' -f1)" "$f"
		done | sort >packages.txt
	)
}

rm -rf /out/good /out/bad /out/cut
mkdir -p /out/good /out/bad /out/cut

# The good set is the gathered one with the four replaced, not beside their originals: a set holds one version of a package.
while read -r p f; do
	case $p in
	less | nano | docker-ce | containerd.io) ;;
	*) cp "$f" /out/good/ ;;
	esac
done <"$work/index"
for p in less nano docker-ce containerd.io; do
	repack "$p" 1 /out/good none ''
done

repack less 2 /out/bad fail ''
repack nano 2 /out/bad none "less (>= $(new_version less 2))"

repack less 3 /out/cut hold ''
repack nano 3 /out/cut none ''
repack containerd.io 3 /out/cut hold ''
repack docker-ce 3 /out/cut none ''

for d in /out/good /out/bad /out/cut; do
	list_set "$d"
done
chown -R "$uid:$gid" /out
