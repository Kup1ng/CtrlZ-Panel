#!/bin/sh
# release-os-debs.sh UID GID DIR [ACCEPTED]: the os_debs set of a release (p6-ops 9.1). release-debs.sh runs it inside the pinned Ubuntu
# 24.04 container, never on a server, after the other sets are gathered. DIR holds os-manifest.txt, the package list of a clean 24.04
# server image (the .manifest file Ubuntu publishes beside the cloud image), and node-debs/, the closure of what our bundles add to it.
#
# The set is every package of the list that has had an update since 24.04 was released, with the packages our bundles add, at their current
# version; the three Unbound packages stay out, they move by the unbound bundle (7.3). The measure is the `noble` pocket of the archive, not
# the image's own versions: a server installed from an older image still needs a fix that a newer image already holds. apply-debs.sh
# upgrades only what a host has and holds older, so what a host does not need is carried and never installed.
#
# That same rule is the reason some updates cannot travel: `os` installs no new package, so an update that needs one (a kernel metapackage
# names the image of the new kernel) would fail apt's dry run for the whole set, and every other fix in it with it. A server may be as old as
# the release, so only what the list names and 24.04 already had counts as present. Such a package is left out, with what depends on its new
# version, and named in os-debs/held.txt. The run then fails, unless ACCEPTED (names separated by spaces, or `all`) names every one: a fix
# that no server will get is something the maintainer must know and write into the release notes.
set -eu
uid=$1
gid=$2
accepted=" $(printf '%s' "${4:-}" | tr '\n\t' '  ') "
cd "$3"
tab=$(printf '\t')
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# release-debs.sh sends release-apt-index.sh ahead of this file; a run of the file alone, as the test makes it, reads it from beside it.
command -v apt_index >/dev/null 2>&1 || . "$(dirname "$0")/release-apt-index.sh"
apt_index release-os-debs

# name version of the image; snaps are not packages of apt, and a multiarch name carries its architecture.
grep -v '^snap:' os-manifest.txt | tr -d '\r' | sed -n "s/^\([a-z0-9][a-z0-9+.-]*\)\(:[a-z0-9]*\)\{0,1\}$tab\([^$tab ]*\)\$/\1 \3/p" >"$work/image"
[ -s "$work/image" ] || { echo "release-os-debs: os-manifest.txt names no package" >&2; exit 1; }
for f in node-debs/*.deb; do
	[ -f "$f" ] || { echo "release-os-debs: node-debs/ holds no package" >&2; exit 1; }
	dpkg-deb -f "$f" Package
done >"$work/bundles"

# The candidate of every name at once: the newest version of noble, noble-updates and noble-security, whose signed indexes apt checked.
{ cut -d' ' -f1 "$work/image"; cat "$work/bundles"; } | sort -u >"$work/names"
# shellcheck disable=SC2046
apt-cache policy $(cat "$work/names") |
	awk '/^[^ ]/ { p = $1; sub(/:$/, "", p) } /^  Candidate:/ { if ($2 != "(none)") print p, $2 }' >"$work/candidates"
# The version each name had when 24.04 was released: the `noble` pocket is never changed. noble-updates and noble-security are other
# pockets and do not match " noble/". A name it does not hold came later.
# shellcheck disable=SC2046
apt-cache madison $(cat "$work/names") |
	awk -F'|' '$3 ~ / noble\// { gsub(/ /, "", $1); gsub(/ /, "", $2); if (!($1 in seen)) { seen[$1] = 1; print $1, $2 } }' >"$work/release"
grep -q '^systemd ' "$work/release" || { echo "release-os-debs: apt names no version of systemd in the noble release pocket, so the set cannot be measured" >&2; exit 1; }
candidate() { awk -v n="$1" '$1 == n { print $2; exit }' "$work/candidates"; }
image_version() { awk -v n="$1" '$1 == n { print $2; exit }' "$work/image"; }
release_version() { awk -v n="$1" '$1 == n { print $2; exit }' "$work/release"; }
# What every server surely has: a name of the list that 24.04 already had, and what our bundles install.
{ awk 'NR == FNR { released[$1] = 1; next } $1 in released { print $1 }' "$work/release" "$work/image"; cat "$work/bundles"; } | sort -u >"$work/sure"
sure() { grep -qxF "$1" "$work/sure"; }
owned() { case $1 in unbound | libunbound8 | dns-root-data) return 0 ;; esac; return 1; }

: >"$work/want"
while read -r p _; do
	owned "$p" && continue
	c=$(candidate "$p")
	[ -n "$c" ] || continue
	r=$(release_version "$p")
	if [ -z "$r" ] || dpkg --compare-versions "$c" gt "$r"; then echo "$p=$c" >>"$work/want"; fi
done <"$work/image"
while read -r p; do
	owned "$p" && continue
	[ -z "$(image_version "$p")" ] || continue
	c=$(candidate "$p")
	[ -z "$c" ] || echo "$p=$c" >>"$work/want"
done <"$work/bundles"

rm -rf os-debs
mkdir -p os-debs
[ -s "$work/want" ] || { echo "release-os-debs: nothing changed since 24.04 was released and the bundles add nothing: the set would be empty" >&2; exit 1; }
# shellcheck disable=SC2046
(cd os-debs && apt-get download -qq -o APT::Sandbox::User=root $(sort -u "$work/want"))
# apt writes an epoch into the file name as %3a, and a node refuses a set with such a name (its layout check of debs/). dpkg reads the
# package and version from the file itself, so the name is free.
for f in os-debs/*%3a*.deb; do
	[ -f "$f" ] || continue
	mv "$f" "$(printf '%s' "$f" | sed 's/%3a/./g')"
done

# Two views of a host. A package every server has (scope `sure`) may need only what every server has. A package that came after the release
# (scope `later`) is upgraded only on a server installed from a newer image, which has what the list names.
#
# provided NAME: a virtual name that a package of the host, or of the set, provides.
provided() {
	grep -qxF "$1" "$work/provides.$scope" && return 0
	for who in $(apt-cache showpkg "$1" 2>/dev/null | sed -n '/^Reverse Provides:/,$p' | sed 1d | cut -d' ' -f1); do
		if [ "$scope" = sure ]; then
			! sure "$who" || return 0
		else
			[ -z "$(image_version "$who")" ] || return 0
		fi
	done
	return 1
}
# satisfied ALTERNATIVE ("name", "name:any" or "name (op version)"): a host that takes the set has it.
satisfied() {
	# shellcheck disable=SC2046
	set -- $(printf '%s' "$1" | tr -d '()')
	n=${1%%:*}
	h=$(awk -v n="$n" '$1 == n { print $2; exit }' "$work/have.$scope")
	if [ -n "$h" ]; then
		[ $# -lt 3 ] && return 0
		dpkg --compare-versions "$h" "$2" "$3" && return 0
		return 1
	fi
	provided "$n"
}
# unmet FILE: the first dependency group of the package that nothing satisfies, or nothing.
unmet() {
	{ dpkg-deb -f "$1" Pre-Depends; echo; dpkg-deb -f "$1" Depends; } | tr ',' '\n' | while read -r group; do
		[ -n "$group" ] || continue
		ok=
		old_ifs=$IFS
		IFS='|'
		for alt in $group; do
			IFS=$old_ifs
			if satisfied "$alt"; then ok=1; break; fi
		done
		IFS=$old_ifs
		if [ -z "$ok" ]; then
			printf '%s\n' "$group"
			break
		fi
	done
}

# Leaving one package out can leave another without what it needs, so the pass repeats until nothing more goes.
: >"$work/held"
while :; do
	for scope in sure later; do
		: >"$work/have.$scope"
		: >"$work/provides.$scope"
	done
	# The set's versions come first: the first line of a name is the one that counts. Of a package the set does not move, an old server
	# holds the version of the release, whatever the image of the list holds by now.
	for f in os-debs/*.deb; do
		[ -f "$f" ] || continue
		p=$(dpkg-deb -f "$f" Package)
		line="$p $(dpkg-deb -f "$f" Version)"
		virtual=$(dpkg-deb -f "$f" Provides | tr ',' '\n' | sed 's/(.*//; s/[[:space:]]//g; /^$/d')
		echo "$line" >>"$work/have.later"
		printf '%s\n' "$virtual" >>"$work/provides.later"
		if sure "$p"; then
			echo "$line" >>"$work/have.sure"
			printf '%s\n' "$virtual" >>"$work/provides.sure"
		fi
	done
	cat "$work/image" >>"$work/have.later"
	awk 'NR == FNR { sure[$1] = 1; next } $1 in sure' "$work/sure" "$work/release" >>"$work/have.sure"
	gone=0
	for f in os-debs/*.deb; do
		[ -f "$f" ] || continue
		if sure "$(dpkg-deb -f "$f" Package)"; then scope=sure; else scope=later; fi
		need=$(unmet "$f")
		[ -n "$need" ] || continue
		printf '%s %s needs %s\n' "$(dpkg-deb -f "$f" Package)" "$(dpkg-deb -f "$f" Version)" "$need" >>"$work/held"
		rm -f "$f"
		gone=1
	done
	[ "$gone" = 1 ] || break
done

for f in os-debs/*.deb; do
	[ -f "$f" ] || { echo "release-os-debs: no package of the set can be installed on the image" >&2; exit 1; }
	printf '%s %s %s %s\n' "$(dpkg-deb -f "$f" Package)" "$(dpkg-deb -f "$f" Version)" "$(sha256sum "$f" | cut -d' ' -f1)" "$(basename "$f")"
done | sort >os-debs/packages.txt
sort "$work/held" >os-debs/held.txt
refused=
if [ -s os-debs/held.txt ]; then
	echo "release-os-debs: these updates need a package that not every server has, which os upgrade cannot install, and are left out:" >&2
	cat os-debs/held.txt >&2
	while read -r p _; do
		case $accepted in *" all "* | *" $p "*) ;; *) refused="$refused $p" ;; esac
	done <os-debs/held.txt
fi
chown -R "$uid:$gid" .
if [ -n "$refused" ]; then
	echo "release-os-debs: \`ctrlz-node upgrade os\` would not bring these fixes to any server. Write them into the release notes and then accept them by name: RELEASE_OS_HELD_ACCEPTED=\"${refused# }\"" >&2
	exit 1
fi
