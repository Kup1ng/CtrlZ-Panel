#!/bin/sh
# The gate of `ctrlz adopt` against a real nft and real packets (internal/hostexec TestAdoptGateAgainstNftAndPackets).
# Four network namespaces stand for the host (G), a computer outside it (O), a container on the hub's bridge (I) and one on another
# bridge of Docker (E), as the worker is.
# Arguments: "sudo" or "", gate.nft, the script that removes the gate, the commands of the boot rule (one per line).
# Exit 77: this machine can not run it.
[ -n "${BASH_VERSION:-}" ] || exec bash "$0" "$@"
set -eu

how=$1 gate=$2 removal=$3 boot=$4

for p in nft ip nc ss sysctl; do
	command -v "$p" >/dev/null || { echo "adopt-gate: there is no $p" >&2; exit 77; }
done
if [ "$(id -u)" != 0 ]; then
	# The test asks for sudo only on a runner that is thrown away with its job.
	if [ "$how" = sudo ] && sudo -n true 2>/dev/null; then
		exec sudo -n bash "$0" "$@"
	fi
	echo "adopt-gate: not root" >&2
	exit 77
fi

g=czag-$$-g o=czag-$$-o i=czag-$$-i e=czag-$$-e
dir=$(mktemp -d)
cleanup() {
	for n in "$g" "$o" "$i" "$e"; do
		for pid in $(ip netns pids "$n" 2>/dev/null); do kill "$pid" 2>/dev/null || true; done
		ip netns del "$n" 2>/dev/null || true
	done
	rm -rf "$dir"
}
trap cleanup EXIT

in_ns() { local ns=$1; shift; ip netns exec "$ns" "$@" </dev/null; }
fail() {
	echo "adopt-gate: $*" >&2
	in_ns "$g" nft list ruleset >&2 || true
	exit 1
}
# listen NS ADDRESS PORT: a server that takes one connection after another.
listen() {
	ip netns exec "$1" nc -d -lk "$2" "$3" </dev/null >/dev/null 2>&1 &
	listening "$1" "$2" "$3"
}
listening() {
	local n=0
	until in_ns "$1" ss -Hltn "sport = :$3" | grep -qF -e "$2:$3" -e "[$2]:$3"; do
		n=$((n + 1))
		[ "$n" -lt 100 ] || fail "no server at $2 port $3"
		sleep 0.1
	done
}
dial() { in_ns "$1" nc -z -w 2 "$2" "$3" >/dev/null 2>&1; }
allow() { dial "$1" "$2" "$3" || fail "$4 does not get through"; }
deny() { ! dial "$1" "$2" "$3" || fail "$4 gets through"; }

for n in "$g" "$o" "$i" "$e"; do
	ip netns add "$n"
	ip -n "$n" link set lo up
	# No check for duplicate addresses, set before a link is made so that each is born with it. The nodad below is not enough:
	# for a packet it forwards, the host asks for the neighbour from its link-local address, and while that one is still being
	# checked it sends nothing (Linux ndisc_send_ns), so a dial through the host over IPv6 ends before any rule is asked.
	in_ns "$n" sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0
done
ip link add eth0 netns "$g" type veth peer name eth0 netns "$o"
ip link add br-cz-hubin netns "$g" type veth peer name eth0 netns "$i"
ip -n "$g" link set eth0 up
ip -n "$g" link set br-cz-hubin up
ip -n "$o" link set eth0 up
ip -n "$i" link set eth0 up
for a in 192.0.2.1/24 192.0.2.3/24; do ip -n "$g" addr add "$a" dev eth0; done
for a in 192.0.2.2/24 192.0.2.4/24 192.0.2.5/24; do ip -n "$o" addr add "$a" dev eth0; done
for a in 198.51.100.2/24 198.51.100.3/24; do ip -n "$i" addr add "$a" dev eth0; done
ip -n "$g" addr add 198.51.100.1/24 dev br-cz-hubin
ip -n "$g" addr add fd00:1::1/64 dev eth0 nodad
for a in fd00:1::2/64 fd00:1::4/64; do ip -n "$o" addr add "$a" dev eth0 nodad; done
ip -n "$g" addr add fd00:2::1/64 dev br-cz-hubin nodad
ip -n "$i" addr add fd00:2::2/64 dev eth0 nodad
ip -n "$o" route add default via 192.0.2.1
ip -n "$i" route add default via 198.51.100.1
ip -n "$o" -6 route add default via fd00:1::1
ip -n "$i" -6 route add default via fd00:2::1
ip link add br-cz-egress netns "$g" type veth peer name eth0 netns "$e"
ip -n "$g" link set br-cz-egress up
ip -n "$e" link set eth0 up
ip -n "$g" addr add 203.0.113.1/24 dev br-cz-egress
ip -n "$e" addr add 203.0.113.2/24 dev eth0
ip -n "$g" addr add fd00:3::1/64 dev br-cz-egress nodad
ip -n "$e" addr add fd00:3::2/64 dev eth0 nodad
ip -n "$e" route add default via 203.0.113.1
ip -n "$e" -6 route add default via fd00:3::1
in_ns "$g" sysctl -qw net.ipv4.ip_forward=1
in_ns "$g" sysctl -qw net.ipv6.conf.all.forwarding=1
# The kernel adds a link-local address a moment after its link is up, so the first dial waits for the three of the host.
for dev in eth0 br-cz-hubin br-cz-egress; do
	n=0
	until ip -n "$g" -6 addr show dev "$dev" scope link -tentative | grep -q inet6; do
		n=$((n + 1))
		[ "$n" -lt 100 ] || fail "the host has no link-local address on $dev"
		sleep 0.1
	done
done

for s in "192.0.2.1 22" "192.0.2.1 80" "192.0.2.1 443" "192.0.2.1 9443" "127.0.0.1 443" "fd00:1::1 443" "198.51.100.1 8000"; do
	listen "$g" $s
done
for s in "192.0.2.2 443" "192.0.2.2 8080" "192.0.2.4 443" "192.0.2.5 53" "192.0.2.5 443" "fd00:1::2 443" "fd00:1::4 443"; do
	listen "$o" $s
done
listen "$i" 198.51.100.2 9443
listen "$i" fd00:2::2 9443

# nft takes an empty file as a ruleset, which is why the tool looks at the text of gate.nft itself before it trusts it.
: >"$dir/empty"
in_ns "$g" nft -c -f "$dir/empty" || fail "nft refuses an empty file, so the model of the host tests is wrong"

# Every door is open before the gate, or a closed one afterwards would prove nothing.
open_everything() {
	allow "$o" 192.0.2.1 22 "$1: SSH from outside"
	allow "$o" 192.0.2.1 80 "$1: port 80 of the host"
	allow "$o" 192.0.2.1 443 "$1: port 443 of the host"
	allow "$o" 192.0.2.1 9443 "$1: port 9443 of the host"
	allow "$o" fd00:1::1 443 "$1: port 443 of the host over IPv6"
	allow "$o" 198.51.100.2 9443 "$1: the hub's published port"
	allow "$o" fd00:2::2 9443 "$1: the hub's published port over IPv6"
	allow "$i" 192.0.2.2 8080 "$1: a container to any port outside"
	allow "$i" 192.0.2.4 443 "$1: a container to any address outside"
	allow "$i" 192.0.2.5 443 "$1: a container to a role probe's other port"
	allow "$i" fd00:1::4 443 "$1: a container to any IPv6 address outside"
	allow "$i" 198.51.100.1 8000 "$1: a container to the host"
	allow "$e" 192.0.2.2 443 "$1: a container of another bridge to a probe address"
	allow "$e" 192.0.2.5 53 "$1: a container of another bridge to a role check's address"
	allow "$e" fd00:1::2 443 "$1: a container of another bridge to a probe address over IPv6"
}
open_everything "before the gate"

# Two connections that are open when the gate closes: one to the host's port 443, one to the hub's port.
# held N NS ADDRESS PORT
held() {
	mkfifo "$dir/send$1"
	ip netns exec "$2" nc -d -l "$3" "$4" </dev/null >"$dir/got$1" 2>/dev/null &
	listening "$2" "$3" "$4"
	ip netns exec "$o" nc "$3" "$4" <"$dir/send$1" >/dev/null 2>&1 &
}
arrived() {
	local n=0
	until grep -q before "$dir/got$1"; do
		n=$((n + 1))
		[ "$n" -lt 100 ] || fail "the held connection $1 carries nothing before the gate"
		sleep 0.1
	done
}
held 1 "$g" 192.0.2.3 443
exec 8>"$dir/send1"
held 2 "$i" 198.51.100.3 9443
exec 9>"$dir/send2"
echo before >&8
echo before >&9
arrived 1
arrived 2

mapfile -t cmds <"$boot"
[ "${#cmds[@]}" -eq 2 ] || fail "the boot rule has ${#cmds[@]} commands"
! in_ns "$g" sh -c "${cmds[1]}" >/dev/null 2>&1 || fail "the boot rule's check passes with no gate"
# Twice: loading it again is how a step is repeated.
for round in 1 2; do
	in_ns "$g" sh -c "${cmds[0]}" || fail "round $round: the boot rule can not load the gate"
	in_ns "$g" sh -c "${cmds[1]}" || fail "round $round: the boot rule's check does not see the gate"
done

deny "$o" 192.0.2.1 80 "port 80 of the host"
deny "$o" 192.0.2.1 443 "port 443 of the host"
deny "$o" fd00:1::1 443 "port 443 of the host over IPv6"
deny "$o" 192.0.2.1 9443 "port 9443 of the host"
allow "$o" 192.0.2.1 22 "SSH from outside"
allow "$g" 127.0.0.1 443 "the host to itself"
# A port the host itself holds is not the forward path, so nothing is recorded yet.
! in_ns "$g" nft list set inet ctrlz_gate seen9443_4 | grep -qF 192.0.2.2 || fail "a source was recorded on the input path"
deny "$o" 198.51.100.2 9443 "the hub's published port"
deny "$o" fd00:2::2 9443 "the hub's published port over IPv6"
in_ns "$g" nft list set inet ctrlz_gate seen9443_4 | grep -qF 192.0.2.2 || fail "the IPv4 source of the dial to 9443 is not recorded"
# Which of its two addresses the computer outside dials from is the kernel's choice.
in_ns "$g" nft list set inet ctrlz_gate seen9443_6 | grep -qF fd00:1:: || fail "the IPv6 source of the dial to 9443 is not recorded"

allow "$i" 192.0.2.2 443 "the hub's probe"
allow "$i" 192.0.2.5 53 "the hub's role check"
allow "$i" fd00:1::2 443 "the hub's probe over IPv6"
deny "$i" 192.0.2.2 8080 "a probe address on another port"
deny "$i" 192.0.2.4 443 "an address that is no probe"
deny "$i" 192.0.2.5 443 "a role probe on another port than 53"
deny "$i" fd00:1::4 443 "an IPv6 address that is no probe"
deny "$i" 198.51.100.1 8000 "a container to the host"
# The probes are the hub's alone: the worker sits on another bridge, and it runs on a copy of the database with messages queued.
deny "$e" 192.0.2.2 443 "a container of another bridge to a probe address"
deny "$e" 192.0.2.5 53 "a container of another bridge to a role check's address"
deny "$e" fd00:1::2 443 "a container of another bridge to a probe address over IPv6"
allow "$g" 198.51.100.2 9443 "the host to a container"
allow "$g" 192.0.2.2 8080 "the host to the outside"

echo after >&8
echo after >&9
sleep 2
! grep -q after "$dir/got1" || fail "a connection to port 443 that was open goes on"
! grep -q after "$dir/got2" || fail "a connection to port 9443 that was open goes on"

# The listings, for the test to read them back the way the host tool does.
for c in prerouting forward input; do
	echo "== chain $c"
	in_ns "$g" nft list chain inet ctrlz_gate "$c"
done
echo "== end"

# The removal can be repeated, and leaves every door as it was.
for round in 1 2; do
	ip netns exec "$g" nft -f - <"$removal" || fail "round $round: the gate can not be removed"
done
! in_ns "$g" nft list tables | grep -qF ctrlz_gate || fail "the gate is still there"
open_everything "after the gate"
