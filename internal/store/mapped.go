package store

import (
	"net/netip"
	"strconv"
	"strings"
)

// An IPv6 column can hold an IPv4-mapped address (::ffff:a.b.c.d): it passes the family check of the database, and the save path
// accepted it until it learned to refuse it (profiles.parseIP). The blob refuses it in a target, so such a row kept its whole
// profile from reaching the nodes, and in the block response and in ECS it was compiled into a wrong answer. Folding it where a
// row is read heals every reader at once (the API, export, Duplicate and the compiler) with no data migration: a stored value
// keeps its meaning, the IPv4 address it spells, and the next write that rewrites the row stores that form.
//
// The text is the database's own (host() of an inet, a cidr as text), which writes a mapped address as this prefix and the dotted
// quad, however it was typed. So the IPv4 address is read off the text and no address is rendered in Go (the network-cut rule).
const mappedPrefix = "::ffff:"

// unmapped is the IPv4 address a mapped address spells, when v6 is one.
func unmapped(v6 string) (string, bool) {
	rest, ok := strings.CutPrefix(v6, mappedPrefix)
	if !ok {
		return "", false
	}
	a, err := netip.ParseAddr(rest)
	return rest, err == nil && a.Is4()
}

// foldMapped moves a mapped address of the IPv6 value to the IPv4 value. An IPv4 value that is already set wins, and the mapped
// one is dropped: it said nothing the row does not already say for IPv4, and the row has no IPv6 address to give.
func foldMapped(v4, v6 string) (string, string) {
	a, ok := unmapped(v6)
	if !ok {
		return v4, v6
	}
	if v4 == "" {
		v4 = a
	}
	return v4, ""
}

// foldMappedSubnet is foldMapped for the cidr text of ECS. A mapped subnet has at least the 96 bits of the mapping, so its IPv4
// prefix is what is left of them.
func foldMappedSubnet(v4, v6 string) (string, string) {
	addr, bits, _ := strings.Cut(v6, "/")
	a, ok := unmapped(addr)
	n, err := strconv.Atoi(bits)
	if !ok || err != nil || n < 96 || n > 128 {
		return v4, v6
	}
	if v4 == "" {
		v4 = a + "/" + strconv.Itoa(n-96)
	}
	return v4, ""
}

// foldMappedOptions folds the address columns of an options row that are not a target (scanTarget folds those).
func foldMappedOptions(o *OptionsRow) {
	o.BlockV4, o.BlockV6 = foldMapped(o.BlockV4, o.BlockV6)
	o.ECSV4, o.ECSV6 = foldMappedSubnet(o.ECSV4, o.ECSV6)
}
