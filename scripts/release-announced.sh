#!/bin/sh
# Sourced by the scripts that download something sources.yaml does not list (scripts/release-debs.sh, scripts/vmlab/lab-inputs.sh).
# Fixed rule 4: nothing is fetched before the owner has been told, and the orchestrator writes the day it did into the last column
# of tools/release/announced.tsv. A script calls announced_require with the rows it is about to use, before it starts a download, so
# a run that cannot go on stops at once, with exit 70, and names every row that is missing in one message.
#
#   announced_require FILE NAME...      exit 70 listing each NAME whose row has no valid day, or no row at all
#
# A day in the future counts as missing, as in internal/release (Input.Announcement): a clock that is wrong must not open a fetch.

announced_require() {
	_af=$1
	shift
	[ -f "$_af" ] || {
		echo "release: no announcement file $_af" >&2
		exit 70
	}
	_today=$(date -u +%Y-%m-%d)
	_miss=0
	for _n in "$@"; do
		_row=$(awk -F '\t' -v n="$_n" '$1 == n { print; exit }' "$_af")
		if [ -z "$_row" ]; then
			echo "release: $_n has no row in $_af, so it was never announced to the owner" >&2
			_miss=1
			continue
		fi
		_day=$(printf '%s\n' "$_row" | awk -F '\t' '{ print $5 }')
		case $_day in
		[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) ;;
		*)
			echo "release: $_n is not announced: the last column of its row in $_af is empty or not a day (fixed rule 4: $(printf '%s\n' "$_row" | awk -F '\t' '{ print $3 ", about " $4 }'))" >&2
			_miss=1
			continue
			;;
		esac
		# String comparison of two YYYY-MM-DD days is a date comparison.
		if [ "$_day" \> "$_today" ]; then
			echo "release: $_n is announced for $_day, which is after today ($_today)" >&2
			_miss=1
		fi
	done
	[ "$_miss" = 0 ] || exit 70
	return 0
}

# sources_require BIN SOURCES [NAME...]: exit 70 listing every input of tools/release/sources.yaml (or only the NAMEs) that is not
# announced, and every file input that is announced and not yet pinned. BIN is a built ctrlz-release; its `sources` command prints
# one line per input (name, kind, state, pin), so the judgement of what announced and pinned mean stays in internal/release.
# `ctrlz-release fetch` and `images --sources` refuse the same inputs themselves with exit 1; this runs first so that a lab run stops
# once, with every missing name, before it has spent time on the first download.
sources_require() {
	_bin=$1
	_src=$2
	shift 2
	_list=$("$_bin" sources --sources "$_src") || {
		echo "release: ctrlz-release could not read $_src" >&2
		exit 70
	}
	# A name the file does not list is a typo here or a deleted entry there: it must not read as "nothing to check".
	for _n in "$@"; do
		printf '%s\n' "$_list" | awk -F '\t' -v n="$_n" '$1 == n { f = 1 } END { exit !f }' || {
			echo "release: $_n is not an input of $_src" >&2
			exit 70
		}
	done
	_miss=$(printf '%s\n' "$_list" | awk -F '\t' -v want=" $* " '
		want != "  " && index(want, " " $1 " ") == 0 { next }
		$3 != "announced" { print "release: " $1 " is not announced (" $2 " in sources.yaml, fixed rule 4)"; next }
		$2 == "file" && $4 != "pinned" { print "release: " $1 " is announced but not pinned: run `lab-inputs.sh pins`, review the size and hash it prints, and write them into sources.yaml" }')
	[ -z "$_miss" ] || {
		printf '%s\n' "$_miss" >&2
		exit 70
	}
	return 0
}
