package geoip

import (
	"net/netip"

	"github.com/oschwald/maxminddb-golang/v2"
)

// Info is what the files say about one prefix. Each field is set only when one record of its file
// covers the whole prefix; the zero value of a field is unknown, and a page hides what is unknown.
type Info struct {
	Country string // two capital letters, from the Country file
	City    string // the English name, from the City file
	ASN     uint32 // 0 is unknown
	Org     string // the organisation of the ASN file, cleaned
}

// The records, decoded under maxsize so a longer value costs no memory and is unknown (10.3).
// The tag is the whole of what is read: nothing else of a record is copied.
type countryRecord struct {
	Country struct {
		Code string `maxminddb:"iso_code,maxsize:2"`
	} `maxminddb:"country"`
}

type cityRecord struct {
	City struct {
		Names struct {
			EN string `maxminddb:"en,maxsize:256"`
		} `maxminddb:"names"`
	} `maxminddb:"city"`
}

type asnNumberRecord struct {
	Number uint32 `maxminddb:"autonomous_system_number"`
}

// The organisation is a second decode so that a name over the bound loses the name and not the number.
type asnOrgRecord struct {
	Org string `maxminddb:"autonomous_system_organization,maxsize:256"`
}

// lookup answers from the three readers, each of which may be nil. A reader that panics or was
// closed gives empty values for its field.
func lookup(city, country, asn *maxminddb.Reader, p netip.Prefix) (info Info) {
	p, ok := normalize(p)
	if !ok {
		return Info{}
	}
	ip := p.Addr()
	if res, ok := covering(country, ip, p); ok {
		var rec countryRecord
		if decode(res, &rec) && capitalCode(rec.Country.Code) {
			info.Country = rec.Country.Code
		}
	}
	if res, ok := covering(city, ip, p); ok {
		var rec cityRecord
		if decode(res, &rec) {
			info.City = CleanName(rec.City.Names.EN)
		}
	}
	if res, ok := covering(asn, ip, p); ok {
		var num asnNumberRecord
		if decode(res, &num) {
			info.ASN = num.Number
		}
		var org asnOrgRecord
		if decode(res, &org) {
			info.Org = CleanName(org.Org)
		}
	}
	return info
}

// decode fills v from the record and reports whether it did: a value over its maxsize, a type
// that does not fit or a panic leaves the field unknown, never half filled.
func decode(res maxminddb.Result, v any) bool {
	var err error
	if runKept(func() { err = res.Decode(v) }) {
		return false
	}
	return err == nil
}

// covering looks ip up and reports the result when a record covers the whole prefix p: the
// record's network is at least as wide as p, and holds it because it holds p's first address.
func covering(r *maxminddb.Reader, ip netip.Addr, p netip.Prefix) (res maxminddb.Result, ok bool) {
	if r == nil {
		return res, false
	}
	if panicked := runKept(func() { res = r.Lookup(ip) }); panicked {
		return res, false
	}
	if !res.Found() {
		return res, false
	}
	rp := res.Prefix()
	if !rp.IsValid() || rp.Addr().Is4() != ip.Is4() || rp.Bits() > p.Bits() {
		return res, false
	}
	return res, true
}

// normalize makes the prefix the form the files are searched in: masked, with no zone, and an
// IPv4-mapped IPv6 prefix turned into its IPv4 prefix. A prefix shorter than the mapping (a
// ::ffff:0:0/80) is not one network of either file, so it is unknown.
func normalize(p netip.Prefix) (netip.Prefix, bool) {
	if !p.IsValid() {
		return p, false
	}
	a, bits := p.Addr().WithZone(""), p.Bits()
	if a.Is4In6() {
		if bits < 96 {
			return p, false
		}
		a, bits = a.Unmap(), bits-96
	}
	q, err := a.Prefix(bits)
	if err != nil {
		return p, false
	}
	return q, true
}
