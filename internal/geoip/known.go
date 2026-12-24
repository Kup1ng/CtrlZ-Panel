package geoip

import (
	"net/netip"

	"github.com/oschwald/maxminddb-golang/v2"
)

// KnownAddress is an address whose country does not change from one month of the DB-IP file to the next.
type KnownAddress struct {
	Addr    netip.Addr
	Country string
}

// known is the list of 10.1: nineteen addresses compiled into the binary, ten in Iran. A file that puts many of them elsewhere is
// a file of another world (a scrambled tree, a swapped country field), which no structural check sees. The Iranian ones are the
// resolvers of Iranian operators, unicast and national. The others are public resolvers and root servers, every one of them
// anycast: a database places an anycast address where it likes, so they are the weaker witnesses and are held to less. The first
// real file (p6-catalog 17.7, 2026-12-24) confirmed these nineteen and placed a twentieth, the IPv6 resolver 2001:4860:4860::8888,
// in CA; it is out rather than replaced by an address nobody has seen a file answer.
func known() []KnownAddress {
	return []KnownAddress{
		{netip.MustParseAddr("217.218.127.127"), "IR"}, // a resolver of the national operator
		{netip.MustParseAddr("217.218.155.155"), "IR"},
		{netip.MustParseAddr("85.15.1.14"), "IR"}, // Shatel
		{netip.MustParseAddr("85.15.1.15"), "IR"},
		{netip.MustParseAddr("78.157.42.100"), "IR"}, // Electro
		{netip.MustParseAddr("78.157.42.101"), "IR"},
		{netip.MustParseAddr("178.22.122.100"), "IR"}, // Shecan
		{netip.MustParseAddr("185.51.200.2"), "IR"},
		{netip.MustParseAddr("185.55.226.26"), "IR"}, // Begzar
		{netip.MustParseAddr("185.55.225.25"), "IR"},

		{netip.MustParseAddr("8.8.8.8"), "US"}, // Google public DNS
		{netip.MustParseAddr("8.8.4.4"), "US"},
		{netip.MustParseAddr("208.67.222.222"), "US"}, // OpenDNS
		{netip.MustParseAddr("208.67.220.220"), "US"},
		{netip.MustParseAddr("4.2.2.2"), "US"},
		{netip.MustParseAddr("198.41.0.4"), "US"},   // a.root-servers.net
		{netip.MustParseAddr("192.5.5.241"), "US"},  // f.root-servers.net
		{netip.MustParseAddr("193.0.14.129"), "NL"}, // k.root-servers.net
		{netip.MustParseAddr("202.12.27.33"), "JP"}, // m.root-servers.net
	}
}

// Known returns a copy of the list, so a test builds a file that holds exactly these answers.
func Known() []KnownAddress { return known() }

// The bounds of the rule: how many addresses of each group a file may answer otherwise. A database is wrong about one address now
// and then, and a month's file must not be refused for it; one that is scrambled, swapped or of another kind is wrong about most.
// The two groups are counted apart, so that neither a lost Iran nor a lost rest hides behind the other.
const (
	maxWrongIR    = 1
	maxWrongOther = 2
)

// Mismatch is an address of the list that a file places elsewhere. Got is the file's country code, "" where it gives none.
type Mismatch struct {
	Addr      netip.Addr
	Want, Got string
}

// CheckKnown is the known-address rule of 10.1 on a Country file. It returns every address the file answers otherwise, whether
// the file passes or not, so that a person sees a list going stale before it refuses anything; and it refuses a file that answers
// more than one Iranian address or more than two of the others otherwise (a test pins the list and the bounds, so that editing
// either cannot quietly weaken the rule).
func CheckKnown(r *maxminddb.Reader) (wrong []Mismatch, err error) {
	if r == nil {
		return nil, refuse(KindCountry, ReasonOpen)
	}
	if runKept(func() { wrong, err = checkKnown(r) }) {
		return nil, refuse(KindCountry, ReasonVerify)
	}
	return wrong, err
}

func checkKnown(r *maxminddb.Reader) ([]Mismatch, error) {
	var wrong []Mismatch
	ir, other := 0, 0
	for _, k := range known() {
		var rec countryRecord
		if res := r.Lookup(k.Addr); !res.Found() || res.Decode(&rec) != nil {
			rec = countryRecord{}
		}
		if rec.Country.Code == k.Country {
			continue
		}
		wrong = append(wrong, Mismatch{Addr: k.Addr, Want: k.Country, Got: rec.Country.Code})
		if k.Country == "IR" {
			ir++
		} else {
			other++
		}
	}
	if ir > maxWrongIR || other > maxWrongOther {
		return wrong, refuse(KindCountry, ReasonKnown)
	}
	return wrong, nil
}
