#!/bin/sh
# server.sh: the one entry for an owner with a terminal (spec p6-ops 9.6, T-366).
#
#   sudo sh server.sh panel [--host-bin FILE] [--host-sha256 HEX] keys|install ARGUMENTS...
#   sudo sh server.sh node --script-sha256 HEX [--fleet-dns-ips A,B,...] OPTIONS-OF-NODE.SH...
#
# panel: finds the static ctrlz-host binary (--host-bin, else ./ctrlz-host, else the directory of this script), checks
#   it against the SHA-256 the builder printed (--host-sha256, else the first field of FILE.sha256) and runs `keys` or
#   `install` of p6-ops 9.3 with the rest of the line. The binary is copied into a root-only directory and the COPY is
#   hashed and run, so a directory that another user can write cannot swap it between the check and the run.
# node: takes the options of the install command of the panel (p4-nodes 4.2), plus the SHA-256 of node.sh that the
#   command's own `sha256sum -c` holds. It fetches node.sh from the hub under the key pin, checks the hash and runs it
#   with the same options and the same standard input, so the token is read by node.sh and by nothing here.
#   Before any file is made or byte fetched it refuses a host whose resolver names an address of this node or of the
#   fleet; after a good install it turns off the host's own downloads.
#
# Both refuse anything but Ubuntu 24.04 (amd64) first, before they read an argument. Neither installs a packet filter
# (the panel's is the host tool's, 9.5; a node's is its agent's), and neither fetches from anywhere but the hub of the
# command: no mirror, no apt, no international address (fixed rule 9).
#
# CTRLZ_SERVER_ROOT is a path prefix for every file this script reads or writes and turns the root check off. It exists
# so the tests run the real script against a scratch tree with stand-ins for curl, systemctl and snap; on a server it
# is never set.
set -eu
umask 077
LC_ALL=C
export LC_ALL
# No pathname expansion anywhere: the resolver files and the options are data, and a "*" in a line must stay a character.
set -f

ROOT=${CTRLZ_SERVER_ROOT:-}
# A root shell may have been started with a short or a hostile PATH. Under CTRLZ_SERVER_ROOT the caller owns it, so a
# test can put its stand-ins first.
[ -n "$ROOT" ] || PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

say() { printf '%s\n' "$*"; }
warn() { printf 'ctrlz-server: %s\n' "$*" >&2 || true; }
die() {
	warn "$*"
	exit 1
}
usage() {
	cat >&2 <<'EOF'
usage: sudo sh server.sh panel [--host-bin FILE] [--host-sha256 HEX] keys|install ARGUMENTS...
       sudo sh server.sh node --script-sha256 HEX [--fleet-dns-ips A,B,...] OPTIONS-OF-NODE.SH...
The options after "node" are those of the install command the panel shows; the token goes in on standard input.
EOF
	exit 2
}

WORK=
cleanup() {
	[ -z "$WORK" ] || rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

# ---- what this host is, before anything else -------------------------------------------------------------------------
os_field() {
	grep -m1 "^$1=" "$ROOT/etc/os-release" 2>/dev/null | cut -d= -f2- | tr -d "\"'"
}
require_host() {
	[ "$(os_field ID)" = ubuntu ] && [ "$(os_field VERSION_ID)" = 24.04 ] || die 'this host is not Ubuntu 24.04; nothing was changed'
	[ "$(dpkg --print-architecture 2>/dev/null)" = amd64 ] || die 'this host is not amd64; nothing was changed'
	[ -n "$ROOT" ] || [ "$(id -u)" = 0 ] || die 'must run as root'
}

mkwork() {
	WORK=$(mktemp -d "$ROOT/var/tmp/ctrlz-server.XXXXXX") || die 'cannot make a directory on /var/tmp'
}

# ---- addresses, in one form -------------------------------------------------------------------------------------------
# The resolver files are the host's, so what they say is judged by the value it names and not by its spelling: the
# loop of shared contract 5.2a needs an address to be found whether it is written 2001:DB8::1, 2001:db8:0:0:0:0:0:1,
# [2001:db8::1] or fe80::1%eth0, and ::ffff:192.0.2.1 is the IPv4 address 192.0.2.1. canon sets CANON to that form or
# returns 1. An IPv4 octet with a leading zero is refused, not read: glibc's inet_aton reads it as octal, and a value
# that two readers read differently is no value to compare.
canon4() {
	case $1 in '' | *[!0-9.]* | .* | *. | *..*) return 1 ;; esac
	_ifs=$IFS
	IFS=.
	# shellcheck disable=SC2086
	set -- $1
	IFS=$_ifs
	[ $# -eq 4 ] || return 1
	for _o in "$@"; do
		case $_o in '' | 0?* | ????*) return 1 ;; esac
		[ "$_o" -le 255 ] || return 1
	done
	CANON=$1.$2.$3.$4
}

# groups STRING: sets GCOUNT to the number of colon-separated groups of STRING, each 1 to 4 hex digits, and GLIST to
# them, each without leading zeros, one space apart. Returns 1 on any other shape.
groups() {
	GCOUNT=0
	GLIST=
	[ -n "$1" ] || return 0
	_ifs=$IFS
	IFS=:
	# shellcheck disable=SC2086
	set -- $1
	IFS=$_ifs
	for _g in "$@"; do
		case $_g in '' | *[!0-9a-f]* | ?????*) return 1 ;; esac
		while :; do
			case $_g in 0?*) _g=${_g#0} ;; *) break ;; esac
		done
		GLIST="$GLIST $_g"
		GCOUNT=$((GCOUNT + 1))
	done
	GLIST=${GLIST# }
}

canon6() {
	_a=$1
	case $_a in *:::* | *[!0-9a-f:.]*) return 1 ;; esac
	# One colon at an end is no group; two are the "::" of a zero run.
	case $_a in :[!:]* | *[!:]:) return 1 ;; esac
	case $_a in
	*.*)
		# An IPv4 tail becomes its two hexadecimal groups.
		canon4 "${_a##*:}" || return 1
		_t=$CANON
		_ifs=$IFS
		IFS=.
		# shellcheck disable=SC2086
		set -- $_t
		IFS=$_ifs
		_a=${_a%:*}:$(printf '%x:%x' $(($1 * 256 + $2)) $(($3 * 256 + $4)))
		;;
	esac
	case $_a in
	*::*::*) return 1 ;;
	*::*)
		groups "${_a%%::*}" || return 1
		_l=$GLIST
		_lc=$GCOUNT
		groups "${_a#*::}" || return 1
		_r=$GLIST
		_rc=$GCOUNT
		[ $((_lc + _rc)) -le 7 ] || return 1
		_z=
		_n=$((8 - _lc - _rc))
		while [ "$_n" -gt 0 ]; do
			_z="$_z 0"
			_n=$((_n - 1))
		done
		_all="$_l$_z $_r"
		;;
	*)
		groups "$_a" || return 1
		[ "$GCOUNT" -eq 8 ] || return 1
		_all=$GLIST
		;;
	esac
	# shellcheck disable=SC2086
	set -- $_all
	[ $# -eq 8 ] || return 1
	if [ "$1.$2.$3.$4.$5.$6" = 0.0.0.0.0.ffff ]; then
		_h=$((0x$7))
		_k=$((0x$8))
		CANON=$((_h / 256)).$((_h % 256)).$((_k / 256)).$((_k % 256))
		return 0
	fi
	CANON=$1:$2:$3:$4:$5:$6:$7:$8
}

canon() {
	_c=$(printf '%s' "$1" | tr 'A-F' 'a-f')
	_c=${_c%%[%]*}
	case $_c in \[*\])
		_c=${_c#\[}
		_c=${_c%\]}
		;;
	esac
	case $_c in
	*:*) canon6 "$_c" ;;
	*) canon4 "$_c" ;;
	esac
}

# is_ip: the characters of an address, which is all the options are held to here; ctrlz-verify judges the value later.
is_ip() {
	case $1 in '' | *[!0-9a-fA-F:.]*) return 1 ;; esac
	case $1 in *.* | *:*) return 0 ;; esac
	return 1
}

# ---- panel ---------------------------------------------------------------------------------------------------------------
run_panel() {
	HOSTBIN=
	HOSTSUM=
	while [ $# -gt 0 ]; do
		case $1 in
		--host-bin | --host-sha256)
			[ $# -ge 2 ] || die "option $1 needs a value"
			if [ "$1" = --host-bin ]; then HOSTBIN=$2; else HOSTSUM=$2; fi
			shift 2
			;;
		--) shift && break ;;
		*) break ;;
		esac
	done
	[ $# -ge 1 ] || usage
	case $1 in
	keys | install) ;;
	*) die "only keys and install are run from here; every other command of ctrlz-host is run as ctrlz once the install is done" ;;
	esac
	if [ -z "$HOSTBIN" ]; then
		# Only the directory this script was read from, never the caller's working directory: a directory that
		# another account can write (/tmp, a home) would supply both the binary and the .sha256 it is checked
		# against, and the binary runs as root. The directory is made absolute so the message below names the file.
		_dir=$(cd "$(dirname "$0")" 2>/dev/null && pwd) || die 'cannot find the directory of this script; give --host-bin'
		HOSTBIN=$_dir/ctrlz-host
	fi
	# A link may point anywhere the next user can change.
	[ -f "$HOSTBIN" ] && [ ! -L "$HOSTBIN" ] || die 'the ctrlz-host binary is not there (a regular file, not a link); give --host-bin'
	if [ -z "$HOSTSUM" ]; then
		[ -f "$HOSTBIN.sha256" ] && [ ! -L "$HOSTBIN.sha256" ] || die 'no SHA-256 for ctrlz-host: give --host-sha256 with the hash the builder printed'
		_line=$(head -n 1 "$HOSTBIN.sha256")
		HOSTSUM=${_line%% *}
	fi
	case $HOSTSUM in *[!0-9a-f]* | '') die 'the SHA-256 of ctrlz-host is not 64 lower-case hexadecimal digits' ;; esac
	[ "${#HOSTSUM}" = 64 ] || die 'the SHA-256 of ctrlz-host is not 64 lower-case hexadecimal digits'

	mkwork
	cp "$HOSTBIN" "$WORK/ctrlz-host" || die 'cannot copy ctrlz-host'
	chmod 0700 "$WORK/ctrlz-host"
	printf '%s  %s\n' "$HOSTSUM" "$WORK/ctrlz-host" | sha256sum -c --status - || die 'ctrlz-host does not match its SHA-256; nothing was run'
	say "ctrlz-host ($HOSTBIN) matches its SHA-256"
	_rc=0
	"$WORK/ctrlz-host" "$@" || _rc=$?
	exit "$_rc"
}

# ---- node ----------------------------------------------------------------------------------------------------------------
# What the host may not use as its resolver: this node's own addresses, and the DNS_IP of every other node. A node
# that asks itself, or a node of the fleet, for names would be answered by the free path and the query would come
# back to it (shared contract 5.2a; T-561).
check_resolver() {
	_own=" "
	for _a in "$DNS_BIND" "$DNS_ADV" "$PROXY_BIND" "$PROXY_ADV" "$FREE_BIND" "$FREE_ADV"; do
		[ -n "$_a" ] || continue
		canon "$_a" || die 'an address of the options is not an address'
		_own="$_own$CANON "
	done
	_fleet=" "
	if [ -n "$FLEET" ]; then
		_ifs=$IFS
		IFS=,
		# The characters were checked at the option: no glob and no space can be in the value.
		# shellcheck disable=SC2086
		set -- $FLEET
		IFS=$_ifs
		for _a in "$@"; do
			canon "$_a" || die 'bad --fleet-dns-ips'
			_fleet="$_fleet$CANON "
		done
	fi
	for _f in /run/systemd/resolve/resolv.conf /etc/resolv.conf; do
		[ -r "$ROOT$_f" ] || continue
		# At most 64 KiB, and a line is read as a resolver does: the word, then the address.
		_lines=$(head -c 65536 "$ROOT$_f" | tr -d '\r')
		_nl='
'
		_ifs=$IFS
		IFS=$_nl
		for _l in $_lines; do
			IFS=$_ifs
			# shellcheck disable=SC2086
			set -- $_l
			if [ "${1:-}" = nameserver ] && [ -n "${2:-}" ]; then
				canon "$2" || die "a nameserver line of $_f is not an address this script can compare; nothing was changed"
				case $_own in *" $CANON "*) die "the host's resolver ($_f) names an address of this node, $CANON; a node must not ask itself for names. Nothing was changed" ;; esac
				case $_fleet in *" $CANON "*) die "the host's resolver ($_f) names the DNS address of a node of the fleet, $CANON. Nothing was changed" ;; esac
			fi
			IFS=$_nl
		done
		IFS=$_ifs
	done
}

# The host's own downloads (p6-ops 9.6, question 5): a node downloads from the panel only, and the `os` class replaces
# these. Each unit is masked, which stops it and keeps a package's postinst from enabling it again.
DOWNLOAD_UNITS="apt-daily.timer apt-daily.service apt-daily-upgrade.timer apt-daily-upgrade.service motd-news.timer motd-news.service esm-cache.service apt-news.service update-notifier-motd.timer update-notifier-motd.service fwupd-refresh.timer fwupd-refresh.service update-notifier-download.timer update-notifier-download.service"

# snapd_off: an administrator masked the snap daemon, so nothing starts it, and it does not run. It then refreshes nothing, and its
# client finds nobody to ask for a hold. One that is only disabled comes back: snapd.seeded.service starts its socket at the next boot.
snapd_off() {
	[ "$(systemctl is-enabled snapd.service 2>/dev/null </dev/null)" = masked ] || return 1
	! systemctl is-active --quiet snapd.service >/dev/null 2>&1 </dev/null
}

stop_host_downloads() {
	_failed=
	for _u in $DOWNLOAD_UNITS; do
		_found=
		for _d in /lib/systemd/system /usr/lib/systemd/system /etc/systemd/system; do
			if [ -e "$ROOT$_d/$_u" ] || [ -L "$ROOT$_d/$_u" ]; then _found=1; fi
		done
		[ -n "$_found" ] || continue
		systemctl mask --now "$_u" >/dev/null 2>&1 </dev/null || _failed="$_failed $_u"
	done
	if command -v snap >/dev/null 2>&1; then
		snap refresh --hold >/dev/null 2>&1 </dev/null || snapd_off || _failed="$_failed snap-refresh-hold"
	fi
	[ -z "$_failed" ] || die "the node is installed, but the host's own downloads could not be turned off:$_failed"
}

# fetch_script: node.sh from the hub, under the hub's key pin and nowhere else. -k skips only the chain, which no
# public root signs; the pin is the authentication. A cut connection is tried again up to 4 times (5 tries in
# all, the bound of 9.6, which a test pins), as node.sh does for its own requests, because the hub's door closes a source that opens connections too fast.
fetch_script() {
	_n=1
	while :; do
		_rc=0
		curl --fail --silent --show-error --insecure --pinnedpubkey "$PIN" --proto '=https' --tlsv1.3 \
			--connect-timeout 15 --max-time 120 --retry 5 --retry-delay 15 --max-filesize 1048576 \
			--output "$WORK/node.sh" "https://$HUB_ADDR/install/node.sh" </dev/null || _rc=$?
		[ "$_rc" -ne 0 ] || return 0
		case $_rc in
		7 | 18 | 35 | 52 | 55 | 56) ;;
		*) die "fetching node.sh failed (curl exit $_rc)" ;;
		esac
		[ "$_n" -lt 5 ] || die "fetching node.sh failed (curl exit $_rc after $_n tries)"
		sleep "$_n"
		_n=$((_n + 1))
	done
}

run_node() {
	SCRIPT_SHA=
	FLEET=
	HUB=
	PIN=
	TOKEN_STDIN=
	DNS_BIND=
	DNS_ADV=
	PROXY_BIND=
	PROXY_ADV=
	FREE_BIND=
	FREE_ADV=
	# Every option but the two of this script is node.sh's and goes on to it as it came, in its order. The loop walks the
	# original arguments by a count and puts each one that is kept at the end of the list, so what is left is the list.
	_n=$#
	while [ "$_n" -gt 0 ]; do
		if [ "$1" = --token-stdin ]; then
			TOKEN_STDIN=1
			set -- "$@" "$1"
			shift
			_n=$((_n - 1))
			continue
		fi
		[ "$_n" -ge 2 ] || die "option $1 needs a value"
		_keep=1
		case $1 in
		--script-sha256)
			SCRIPT_SHA=$2
			_keep=
			;;
		--fleet-dns-ips)
			FLEET=$2
			_keep=
			;;
		--hub) HUB=$2 ;;
		--pin) PIN=$2 ;;
		--root | --free-outgoing-ip | --panel-addrs) ;;
		--dns-bind-ip) DNS_BIND=$2 ;;
		--dns-advertised-ip) DNS_ADV=$2 ;;
		--proxy-bind-ip) PROXY_BIND=$2 ;;
		--proxy-advertised-ip) PROXY_ADV=$2 ;;
		--free-bind-ip) FREE_BIND=$2 ;;
		--free-advertised-ip) FREE_ADV=$2 ;;
		*) die 'unknown option (the token is read from stdin only)' ;;
		esac
		if [ -n "$_keep" ]; then set -- "$@" "$1" "$2"; fi
		shift 2
		_n=$((_n - 2))
	done
	[ -n "$TOKEN_STDIN" ] || die '--token-stdin is required'
	[ -n "$HUB" ] && [ -n "$PIN" ] || die '--hub and --pin are required'
	case $SCRIPT_SHA in *[!0-9a-f]* | '') die '--script-sha256 is required: the SHA-256 of node.sh that the install command checks' ;; esac
	[ "${#SCRIPT_SHA}" = 64 ] || die 'bad --script-sha256'
	# In a bracket expression the "]" comes first and the "[" and "-" are literal.
	case $HUB in *[!]0-9A-Za-z.:[-]*) die 'bad --hub' ;; esac
	case $PIN in sha256//*) ;; *) die 'bad --pin' ;; esac
	case ${PIN#sha256//} in '' | *[!A-Za-z0-9+/=]*) die 'bad --pin' ;; esac
	[ -n "$DNS_ADV" ] || DNS_ADV=$DNS_BIND
	[ -n "$PROXY_ADV" ] || PROXY_ADV=$PROXY_BIND
	for _a in "$DNS_BIND" "$DNS_ADV" "$PROXY_BIND" "$PROXY_ADV"; do
		is_ip "$_a" || die 'the four addresses (--dns-bind-ip, --dns-advertised-ip, --proxy-bind-ip, --proxy-advertised-ip) must be IP addresses'
	done
	if [ -n "$FREE_BIND" ] || [ -n "$FREE_ADV" ]; then
		[ -n "$FREE_BIND" ] && [ -n "$FREE_ADV" ] || die '--free-bind-ip and --free-advertised-ip are given together or not at all'
		is_ip "$FREE_BIND" && is_ip "$FREE_ADV" || die 'the free addresses (--free-bind-ip, --free-advertised-ip) must be IP addresses'
	fi
	case $FLEET in *[!0-9a-fA-F:.,]*) die 'bad --fleet-dns-ips' ;; esac
	case $FLEET in , | ,* | *, | *,,*) die 'bad --fleet-dns-ips' ;; esac

	# Before a file is made or a byte fetched.
	check_resolver

	# The address curl dials, as node.sh forms it.
	case $HUB in
	\[*\]:*) HUB_ADDR=$HUB ;;
	\[*\]) HUB_ADDR=$HUB:9443 ;;
	*:*:*) HUB_ADDR="[$HUB]:9443" ;;
	*:*) HUB_ADDR=$HUB ;;
	*) HUB_ADDR=$HUB:9443 ;;
	esac

	mkwork
	fetch_script
	printf '%s  %s\n' "$SCRIPT_SHA" "$WORK/node.sh" | sha256sum -c --status - || die 'node.sh does not match --script-sha256; nothing was run'
	_rc=0
	# Standard input is the caller's: node.sh reads the token from it, and this script never does.
	sh "$WORK/node.sh" "$@" || _rc=$?
	[ "$_rc" -eq 0 ] || exit "$_rc"
	stop_host_downloads
	say 'node installed; the host downloads nothing of its own now'
}

# ---- entry ---------------------------------------------------------------------------------------------------------------
[ $# -ge 1 ] || usage
case $1 in help | -h | --help) usage ;; esac
require_host
mode=$1
shift
case $mode in
panel) run_panel "$@" ;;
node) run_node "$@" ;;
*) usage ;;
esac
