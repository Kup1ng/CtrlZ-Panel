package api

import (
	"net/netip"

	"github.com/Kup1ng/CtrlZ-Panel/internal/api/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/geoip"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// City and ISP of an address (p6-catalog 10.3, P3 5). They are looked up in the GeoIP files at the moment the answer is made, from the
// prefix of a row the caller's own tenant owns, and are never stored: a new monthly file therefore acts on the next request, and no
// tenant row ever holds a place that another database version said. The columns authorized_ips.city and .isp of the schema are not
// read for an answer for the same reason; nothing writes them, and a value that somehow got there must not outlive the file it came from.

// Geo is what the tenant routes ask of the GeoIP files. *geoip.Service is the production one; nil means the files are not mounted, and
// every place is unknown (the page hides the column).
type Geo interface {
	Lookup(p netip.Prefix) geoip.Info
}

// placeOf gives the city and the network name of a prefix, each nil when the files do not say it for the whole prefix. A request whose
// prefix is wider than one record of the files (an Authorized subnet that spans two cities) is answered with nothing, not with the
// place of its first address.
func (s *Server) placeOf(p netip.Prefix) (city, isp *string) {
	if s.d.Geo == nil {
		return nil, nil
	}
	in := s.d.Geo.Lookup(p)
	return strp(in.City), strp(in.Org)
}

// placeAuthorized sets City and ISP of every row from the files, replacing what the row read from its columns, and returns the rows.
func (s *Server) placeAuthorized(rows []store.AuthorizedRow) []store.AuthorizedRow {
	for i := range rows {
		rows[i].City, rows[i].ISP = s.placeOf(rows[i].CIDR)
	}
	return rows
}

// placeClient sets City and ISP of a Client from its address (p6-catalog 10.3: the Clients list uses the same call). A client with no
// address, or one that does not parse, has no place; the file's record must cover the single address, as for any other prefix.
func (s *Server) placeClient(o gen.Client) gen.Client {
	o.City, o.Isp = nil, nil
	if o.Ip == nil {
		return o
	}
	a, err := netip.ParseAddr(*o.Ip)
	if err != nil {
		return o
	}
	a = a.Unmap()
	o.City, o.Isp = s.placeOf(netip.PrefixFrom(a, a.BitLen()))
	return o
}
