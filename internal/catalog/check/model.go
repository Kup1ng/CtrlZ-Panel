package check

import (
	"fmt"
	"sort"
)

// MaxSamples bounds the names a Result keeps: a report names at most 20 per rule (6.4), and a hostile base cannot make a
// check list a million of them.
const MaxSamples = 20

// Result is the outcome of one line of the gate. A line passes when Total is zero.
type Result struct {
	ID string
	// Required marks the lines that also stop a release (the R of 8.7).
	Required bool
	// Total counts every violation, Samples keeps the first MaxSamples in a stable order.
	Total   int
	Samples []string
	// Info carries counts a line reports without failing on them (S6, S10).
	Info map[string]int
}

// Failed reports whether the line found a violation.
func (r Result) Failed() bool { return r.Total > 0 }

func (r *Result) add(format string, a ...any) {
	r.Total++
	if len(r.Samples) < MaxSamples {
		r.Samples = append(r.Samples, fmt.Sprintf(format, a...))
	}
}

func (r *Result) info(k string, n int) {
	if r.Info == nil {
		r.Info = map[string]int{}
	}
	r.Info[k] += n
}

// finish sorts the samples so two runs over the same input report the same lines.
func (r *Result) finish() Result {
	sort.Strings(r.Samples)
	return *r
}

// Origin says who wrote a service or a row.
type Origin string

const (
	OriginBase   Origin = "base"
	OriginAdmin  Origin = "admin"
	OriginImport Origin = "import"
)

// DomainKind is the kind of a service domain: a suffix (`domain`) or one host (`full`).
type DomainKind string

const (
	KindDomain DomainKind = "domain"
	KindFull   DomainKind = "full"
)

// DomainState is the result of the checks of 8.5.
type DomainState string

const (
	StateUnknown DomainState = "unknown"
	StateAlive   DomainState = "alive"
	StateDead    DomainState = "dead"
)

// Domain is one effective domain of a service.
type Domain struct {
	Pattern string
	Kind    DomainKind
	Origin  Origin
	State   DomainState
}

// Service is a service as the checks read it.
type Service struct {
	Slug           string
	WireID         uint32
	Category       string
	NameEN, NameFA string
	NameFAReviewed bool
	Origin         Origin
	Iranian        bool
	SingleReviewed bool
	Source         string
	Licence        string
	Aliases        []string
	Logo           string
	Domains        []Domain
}

// Categories are the 12 service categories in id order; their wire ids are 101 to 112 (SC 9.5, 3.2 item 5).
func Categories() []string {
	return []string{"audio", "career", "finance", "gaming", "hosting", "news", "recreation", "shop", "social", "tools", "vendors", "video"}
}

// CategoryWire returns the wire id of a category and whether it is one.
func CategoryWire(c string) (uint16, bool) {
	for i, x := range Categories() {
		if x == c {
			return uint16(101 + i), true
		}
	}
	return 0, false
}

// FirstAdminID is the first wire id an admin's service may take (8.1); the base stays below it.
const FirstAdminID = 1_000_000

// Scope is how a never-proxied row matches: a `domain` row the name and everything under it, a `host` row the name alone.
type Scope string

const (
	ScopeDomain Scope = "domain"
	ScopeHost   Scope = "host"
)

// Row is one row of the never-proxied list.
type Row struct {
	Pattern string
	Scope   Scope
	Origin  Origin
}

// Key identifies a row for a comparison of two lists.
func (r Row) Key() string { return string(r.Scope) + ":" + r.Pattern }

// index is one family of rows with the queries the ranks of 9.1 item 3 ask.
type index struct {
	domain map[string]struct{}
	host   map[string]struct{}
	all    *Set
}

func newIndex() *index {
	return &index{domain: map[string]struct{}{}, host: map[string]struct{}{}, all: NewSet()}
}

func (x *index) add(r Row) {
	if r.Scope == ScopeDomain {
		x.domain[r.Pattern] = struct{}{}
	} else {
		x.host[r.Pattern] = struct{}{}
	}
	x.all.Add(r.Pattern)
}

// covers reports whether the list would match the name: a domain row at or above it, or a host row equal to it.
func (x *index) covers(n string) bool {
	if _, ok := x.host[n]; ok {
		return true
	}
	return forEachSuffix(n, func(p string) bool { _, ok := x.domain[p]; return ok })
}

// coversWhole reports whether the list matches the name and, for a suffix kind, everything under it.
func (x *index) coversWhole(n string, k DomainKind) bool {
	if k == KindFull {
		return x.covers(n)
	}
	return forEachSuffix(n, func(p string) bool { _, ok := x.domain[p]; return ok })
}

// NoRedirect is the built never-proxied list, indexed by who wrote each row: a base or admin row outranks a service, an
// import row gives way to one (9.1 item 3).
type NoRedirect struct {
	all, strong, weak *index
	n                 int
}

// NewNoRedirect indexes rows. Patterns must be canonical.
func NewNoRedirect(rows []Row) *NoRedirect {
	n := &NoRedirect{all: newIndex(), strong: newIndex(), weak: newIndex(), n: len(rows)}
	for _, r := range rows {
		n.all.add(r)
		if r.Origin == OriginImport {
			n.weak.add(r)
		} else {
			n.strong.add(r)
		}
	}
	return n
}

// Len is the number of rows.
func (n *NoRedirect) Len() int {
	if n == nil {
		return 0
	}
	return n.n
}

// Covers reports whether a name is never proxied: under .ir or .ایران, or matched by a row of any origin.
func (n *NoRedirect) Covers(name string) bool {
	return UnderIR(name) || (n != nil && n.all.covers(name))
}

// CoversWhole is Covers for a service domain of the given kind: the whole of what the domain matches must be covered.
func (n *NoRedirect) CoversWhole(name string, k DomainKind) bool {
	if UnderIR(name) {
		return true
	}
	return n != nil && n.all.coversWhole(name, k)
}

// StrongCovers reports whether a base or admin row, or a TLD of Iran, covers the name (rank 1 of 9.1 item 3).
func (n *NoRedirect) StrongCovers(name string) bool {
	return UnderIR(name) || (n != nil && n.strong.covers(name))
}

// ImportRelated reports whether an import row is equal to, under or above the name (rank 2).
func (n *NoRedirect) ImportRelated(name string) bool {
	return n != nil && n.weak.all.Related(name)
}

// StrongRelated reports whether a base or admin row is equal to, under or above the name.
func (n *NoRedirect) StrongRelated(name string) bool {
	return UnderIR(name) || (n != nil && n.strong.all.Related(name))
}

// Add records one violation. The lines of this package use it through add; the packages that compose a line of their own (the
// shape of a base, the lines of the build) use this one, so every line is bounded and sorted the same way.
func (r *Result) Add(format string, a ...any) { r.add(format, a...) }

// Count records a number a line reports without failing on it.
func (r *Result) Count(k string, n int) { r.info(k, n) }

// Finish sorts the samples so that two runs over the same input report the same lines.
func (r *Result) Finish() Result { return r.finish() }
