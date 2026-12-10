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

// known is the list of 10.1: twenty addresses compiled into the binary, ten in Iran. A file that puts any of them elsewhere is a file
// of another world (a scrambled tree, a swapped country field), which no structural check sees. They are public resolvers and root
// servers, so they stay where they are for years; the Iranian ones are the resolvers of Iranian operators. The list is a first
// guess until the first real file (R1, p6-catalog 17.7) confirms each answer, and a wrong entry is the cheap way to learn it:
// every import would be refused as `known`, and the fix is one line here.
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
		{netip.MustParseAddr("2001:4860:4860::8888"), "US"},
	}
}

// Known returns a copy of the list, so a test builds a file that holds exactly these answers.
func Known() []KnownAddress { return known() }

// CheckKnown is the known-address rule of 10.1 on a Country file: every address of the list answers its country (a test pins
// that ten of them are Iranian, so editing the list cannot quietly weaken the rule).
func CheckKnown(r *maxminddb.Reader) (err error) {
	if r == nil {
		return refuse(KindCountry, ReasonOpen)
	}
	if runKept(func() { err = checkKnown(r) }) {
		return refuse(KindCountry, ReasonVerify)
	}
	return err
}

func checkKnown(r *maxminddb.Reader) error {
	for _, k := range known() {
		res := r.Lookup(k.Addr)
		var rec countryRecord
		if !res.Found() || res.Decode(&rec) != nil || rec.Country.Code != k.Country {
			return refuse(KindCountry, ReasonKnown)
		}
	}
	return nil
}
