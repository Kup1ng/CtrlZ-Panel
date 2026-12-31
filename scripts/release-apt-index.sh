#!/bin/sh
# Read by the two scripts that gather packages inside the Ubuntu container (p6-ops 9.1): release-debs.sh sends this file ahead of each
# of them on the standard input of the container. It only defines apt_index.
#
# apt_index NAME: fetch the indexes of the archive and stop unless every one arrived and is current; NAME starts the message.
#
# A connection, name or time-out failure is "transient" to apt: `apt-get update` warns, keeps what it had and exits 0. The container is
# fresh, so it had nothing, and the candidate of every package of a pocket that was not fetched would be an older one: at worst the
# version 24.04 was released with. The gather would pass, the set would be signed without the security fixes, and a node has no other
# way to get them. A broken signature does not show this: anyone on the path to the archive can drop connections.
apt_index() {
	# The flag and not `-o APT::Update::Error-Mode=any`: apt takes an unknown option name in silence, and refuses an unknown flag.
	apt-get update -qq --error-on=any || { echo "$1: an index of the archive was not fetched" >&2; exit 1; }
	# The second look, at what apt holds and not at how the fetch ended: a pocket that the sources of a changed image no longer list
	# passes the line above. A release line reads "release v=24.04,o=Ubuntu,a=noble-security,n=noble,l=Ubuntu,c=main,b=amd64".
	missing=$(apt-cache policy | awk '
		$1 == "release" {
			a = c = ""
			n = split($2, field, ",")
			for (i = 1; i <= n; i++) {
				if (field[i] ~ /^a=/) a = substr(field[i], 3)
				if (field[i] ~ /^c=/) c = substr(field[i], 3)
			}
			held[a "/" c] = 1
		}
		END {
			split("noble noble-updates noble-security", suite, " ")
			split("main universe", component, " ")
			for (i = 1; i <= 3; i++) for (j = 1; j <= 2; j++) if (!((suite[i] "/" component[j]) in held)) printf " %s/%s", suite[i], component[j]
		}')
	[ -z "$missing" ] || { echo "$1: apt holds no index of:$missing" >&2; exit 1; }
	# The third look, at how old what arrived is. A signature says who made an index, not that it is still the current one: someone on
	# the path can answer with an InRelease and packages saved months ago, and both looks above pass, as apt's own does, since
	# Ubuntu's archive states no Valid-Until. noble-updates and noble-security are published again many times a week, so their Date is
	# judged here; the noble pocket itself has not changed since the release. A deliberate old gather names its own limit.
	max=${RELEASE_APT_MAX_AGE_DAYS:-14}
	case $max in '' | *[!0-9]*) echo "$1: RELEASE_APT_MAX_AGE_DAYS is a number of days" >&2; exit 1 ;; esac
	now=$(date -u +%s)
	for suite in noble-updates noble-security; do
		found=
		# Every list of the suite, so a mirror beside the archive is judged too. APT_LISTS_DIR is for the test with stand-ins.
		for f in "${APT_LISTS_DIR:-/var/lib/apt/lists}"/*_dists_"$suite"_InRelease "${APT_LISTS_DIR:-/var/lib/apt/lists}"/*_dists_"$suite"_Release; do
			[ -f "$f" ] || continue
			made=$(sed -n 's/^Date: //p' "$f" | head -n 1)
			# `date -d ""` is today, so an index without the line is refused before date reads it.
			[ -n "$made" ] && at=$(date -u -d "$made" +%s) || { echo "$1: the index of $suite names no date that reads" >&2; exit 1; }
			echo "$1: the index of $suite is dated $made" >&2
			age=$(((now - at) / 86400))
			[ "$age" -le "$max" ] || {
				# The way past this line turns the replay check off up to the number given, for both pockets, and nothing records it: so
				# the message gives the one number, after a second look that a replay on this path cannot fake.
				echo "$1: the index of $suite is dated $made, more than $max days ago: the fixes published since would be missing. Fetch the InRelease of $suite over another network path; only if it has this Date too, run again with RELEASE_APT_MAX_AGE_DAYS=$age, for that one run" >&2
				exit 1
			}
			found=1
		done
		[ -n "$found" ] || { echo "$1: apt keeps no Release file of $suite, so the age of its index is not known" >&2; exit 1; }
	done
}
