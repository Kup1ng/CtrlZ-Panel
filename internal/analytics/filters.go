package analytics

import (
	"encoding/hex"
	"regexp"
	"strings"

	"github.com/google/uuid"
)

// Filters are the filters of every statistics route (6.4), each at most once. A zero value is no filter.
type Filters struct {
	ProfileID  uuid.UUID // either slot
	EndpointID uuid.UUID
	ClientID   uuid.UUID // the id of a clients row; only with EndpointID
	Protocol   string    // udp, tcp, doh, dot, doq or doh3
	Action     string    // block, bypass or redirect
	Category   *uint16
	Filter     *uint16
	Service    *uint32
	Rule       string // 32 lower case hex digits, the id of a rule
	Domain     string // a normalised name, exactly
	// Countries are two upper case letters; an ASN is its number. Source is where the query came from, destination where
	// the answer points.
	SourceCountry, DestinationCountry string
	SourceASN, DestinationASN         uint32
}

// maxNameText is the longest name a filter or a search takes, the bound the answers give a name. It is not the 253 of the DNS: a
// stored name is the escaped form, where every byte outside [a-z0-9_-] is four characters, so a name of 255 wire octets can be
// about a thousand characters long, and a name the page shows has to be a name the page can search.
const maxNameText = 1024

var (
	reCountry = regexp.MustCompile(`^[A-Z]{2}$`)
	reRuleHex = regexp.MustCompile(`^[0-9a-f]{32}$`)
	// reName is the form of qname_norm (5.4): bytes outside [a-z0-9_-] are written \DDD, so no control or bidi character ever
	// reaches a page or a statement. A dot and a star (a wildcard is not a name, but a domain chip shows one) are allowed.
	reName = regexp.MustCompile(`^[a-z0-9_.\\-]+$`)
)

func isProtocol(s string) bool {
	switch s {
	case "udp", "tcp", "doh", "dot", "doq", "doh3":
		return true
	}
	return false
}

func isAction(s string) bool {
	switch s {
	case "block", "bypass", "redirect":
		return true
	}
	return false
}

// Validate refuses a filter outside its grammar. It judges the text only; whether the client belongs to the tenant is the
// directory's answer.
func (f Filters) Validate() error {
	switch {
	case f.Protocol != "" && !isProtocol(f.Protocol),
		f.Action != "" && !isAction(f.Action),
		f.Rule != "" && !reRuleHex.MatchString(f.Rule),
		f.Domain != "" && (len(f.Domain) > maxNameText || !reName.MatchString(f.Domain)),
		f.SourceCountry != "" && !reCountry.MatchString(f.SourceCountry),
		f.DestinationCountry != "" && !reCountry.MatchString(f.DestinationCountry),
		f.ClientID != uuid.Nil && f.EndpointID == uuid.Nil:
		return ErrBadRequest
	}
	return nil
}

// resolved is a Filters whose client has been turned into the values the tables hold: the ClientHash of its label, and the
// zero id as well for the client `default`, which owns the Plain DNS and unlabelled rows (4.2, 6.1).
type resolved struct {
	Filters
	clientVals []uuid.UUID
}

// defaultLabel is the label of the client that takes every query with no label.
const defaultLabel = "default"

// names of the filters, for the table rule below.
const (
	fProfile  = "profile"
	fEndpoint = "endpoint"
	fClient   = "client"
	fProtocol = "protocol"
	fAction   = "action"
	fCategory = "category"
	fFilter   = "filter"
	fService  = "service"
	fRule     = "rule"
	fDomain   = "domain"
	fSrcCC    = "src_cc"
	fDstCC    = "dst_cc"
	fSrcASN   = "src_asn"
	fDstASN   = "dst_asn"
)

// active lists the filters that are set.
func (f Filters) active() []string {
	var out []string
	add := func(on bool, n string) {
		if on {
			out = append(out, n)
		}
	}
	add(f.ProfileID != uuid.Nil, fProfile)
	add(f.EndpointID != uuid.Nil, fEndpoint)
	add(f.ClientID != uuid.Nil, fClient)
	add(f.Protocol != "", fProtocol)
	add(f.Action != "", fAction)
	add(f.Category != nil, fCategory)
	add(f.Filter != nil, fFilter)
	add(f.Service != nil, fService)
	add(f.Rule != "", fRule)
	add(f.Domain != "", fDomain)
	add(f.SourceCountry != "", fSrcCC)
	add(f.DestinationCountry != "", fDstCC)
	add(f.SourceASN != 0, fSrcASN)
	add(f.DestinationASN != 0, fDstASN)
	return out
}

// inKey is the table of 6.4: which filters a table's sorting key (and so its rows) can answer. A table that cannot answer a
// filter is not asked, and the widget reads the raw log (the reason `raw_only`). The geography table holds one direction
// in each row, so a filter on the other direction is not in its key either.
func inKey(t Table, dir string, name string) bool {
	switch name {
	case fProfile, fEndpoint, fAction:
		return true
	case fClient:
		return t != TableCategory
	case fProtocol:
		return t == TableRaw || t == TableCounts5m || t == TableCounts || t == TableReason || t == TableGeo
	case fCategory:
		return t == TableRaw || t == TableCategory
	case fFilter, fService, fRule:
		return t == TableRaw || t == TableReason
	case fDomain:
		return t == TableRaw || t == TableDomain
	case fSrcCC, fSrcASN:
		return t == TableRaw || (t == TableGeo && dir == "src")
	case fDstCC, fDstASN:
		return t == TableRaw || (t == TableGeo && dir == "dst")
	}
	return false
}

// supports says whether the table can answer every filter that is set.
func (f Filters) supports(t Table, dir string) bool {
	for _, n := range f.active() {
		if !inKey(t, dir, n) {
			return false
		}
	}
	return true
}

// ruleID is the 16 bytes of a rule's hex id.
func ruleID(h string) (uuid.UUID, bool) {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 16 {
		return uuid.Nil, false
	}
	var id uuid.UUID
	copy(id[:], b)
	return id, true
}

// normQ lower-cases the ASCII letters of a search text, the only case qname_norm has.
func normQ(s string) string { return strings.ToLower(s) }
