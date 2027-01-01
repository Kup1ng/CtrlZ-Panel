package build

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

// The thresholds of 8.2 item 5 (D31): a service whose import would grow by more than 30% and at least 10 rows, or shrink by
// more than 30% and at least 3, keeps its previous rows until an admin takes the new ones.
const (
	changePercent = 30
	growMinRows   = 10
	shrinkMinRows = 3
	heldSample    = 5
	changedTop    = 500
	keptTop       = 100
)

// DomainMeta is what the database keeps beside a domain that the effective list does not need (3.2 item 6).
type DomainMeta struct {
	Source, License, Evidence string
}

// Service is a service of the built version: the effective domains of 8.2 and the fields the rows and the wire read.
type Service struct {
	check.Service
	Risk           bool
	AllowedRegions []string
	Geosite        []string
	// Meta is by pattern.
	Meta map[string]DomainMeta
}

// Held is a service whose import rows were kept back (8.2 item 5), listed for the admin with what it would take.
type Held struct {
	Slug string `json:"slug"`
	// Reason is `growth`, `shrink` or `limit`. A `limit` one cannot be taken.
	Reason string `json:"reason"`
	Old    int    `json:"old"`
	New    int    `json:"new"`
	// Added and Removed are at most 5 names each, sorted.
	Added   []string `json:"added,omitempty"`
	Removed []string `json:"removed,omitempty"`
	// RowsSHA256 is the digest of the new rows (`kind pattern` lines, sorted, after items 3 and 4) that `:rebuild` names to take
	// them. When the rows of a later build differ, the digest differs, the old rows stay and the service is listed again.
	RowsSHA256 string `json:"rows_sha256"`
}

// Change is the size of what a build changed in one service, for the 500 that changed most (6.4).
type Change struct {
	Slug    string `json:"slug"`
	Added   int    `json:"added"`
	Removed int    `json:"removed"`
}

// ServicesReport is the part of the report of 6.4 that the services give.
type ServicesReport struct {
	// Drops are the rules of 8.2 item 3 and 4: denylist, suffix, tld, protected, no_redirect, sentinel, other_base, parent,
	// owner (lost the pattern to another service).
	Drops DropMap `json:"drops"`
	// Left are the rules of the export that item 2 dropped.
	Left DropMap `json:"left"`
	// OwnDrops are base or admin domains left out of the effective list: the denylist, a public suffix (a newer list can make a
	// base or admin domain one, and the report says so), and the rank of 9.1 item 3. "empty" names a dropped service the build
	// still emits with no domain at all, so a block or redirect of it matches nothing.
	OwnDrops DropMap `json:"own_drops"`
	// MissingLists are geosite lists a service names that the export lacks.
	MissingLists []string `json:"missing_lists,omitempty"`
	Held         []Held   `json:"held,omitempty"`
	Changed      []Change `json:"changed,omitempty"`
}

// ServiceInput is what the services of a version are built from.
type ServiceInput struct {
	Base []base.Service
	Over Overrides
	// Kept are the deprecated base services that a new base dropped (8.6), with their stored domains as base domains.
	Kept []check.Service
	// Export holds the rules of the lists the services name; nil when no export has an accepted revision (the services keep their
	// previous rows then, as for any other change that the rows of a build cannot say).
	Export *Export
	// Denylist, Protected and Parents are the lists of 9.2, 8.2 and 8.1, with the admin's changes applied.
	Denylist, Protected, Parents *check.Set
	Sentinels                    []base.Sentinel
	// Rows are the never-proxied rows of the base and the admin (9.1 items 1 to 3): the domains of Iranian services are added here.
	Rows []check.Row
	// Previous are the import rows each service had in the current version, to judge growth and shrink.
	Previous map[string][]ImportRow
	// Take names, per slug, the rows_sha256 an admin accepted (`:rebuild`, 15.1).
	Take map[string]string
}

// ServicesOutput is the result of BuildServices.
type ServicesOutput struct {
	// Services are in wire id order.
	Services []Service
	// Rows are the never-proxied rows that the base, the admin and the Iranian services give, merged (9.1 item 1 to 3).
	Rows []check.Row
	// Imported are the final import rows per slug, for the next build's comparison.
	Imported map[string][]ImportRow
	Report   ServicesReport
}

type svcState struct {
	b       *base.Service
	cs      check.Service
	own     []check.Domain // base and admin domains after the admin's removes, the denylist, suffixes and the rank
	meta    map[string]DomainMeta
	ownPat  map[string]bool // patterns of base and admin domains, before drops
	basePat map[string]bool
	rules   int
	fresh   []ImportRow // new import rows after items 3 and 4
	final   []ImportRow
	wire    uint32
}

func rowDigest(rows []ImportRow) string {
	lines := make([]string, len(rows))
	for i, r := range rows {
		lines[i] = r.line()
	}
	sort.Strings(lines)
	h := sha256.New()
	for _, l := range lines {
		h.Write([]byte(l))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// BuildServices applies 8.2: it resolves the effective domains of every service and the import rows of each.
func BuildServices(in ServiceInput) *ServicesOutput {
	rep := ServicesReport{Drops: DropMap{}, Left: DropMap{}, OwnDrops: DropMap{}}
	if in.Export != nil {
		rep.Left = in.Export.Left
	}
	var states []*svcState
	for i := range in.Base {
		s := &in.Base[i]
		states = append(states, &svcState{b: s, cs: s.Check(), wire: s.WireID})
	}
	for _, a := range in.Over.Services {
		states = append(states, &svcState{cs: a, wire: a.WireID})
	}
	for _, k := range in.Kept {
		states = append(states, &svcState{cs: k, wire: k.WireID})
	}
	sort.Slice(states, func(i, j int) bool { return states[i].wire < states[j].wire })

	// Step 1: the domains a service owns (base and admin), and the never-proxied rows its Iranian ones give.
	rows := append([]check.Row(nil), in.Rows...)
	for _, s := range states {
		ownDomains(s, in, &rep)
		if s.cs.Iranian {
			for _, d := range s.own {
				if check.UnderIR(d.Pattern) {
					continue
				}
				sc := check.ScopeHost
				if d.Kind == check.KindDomain {
					sc = check.ScopeDomain
				}
				rows = append(rows, check.Row{Pattern: d.Pattern, Scope: sc, Origin: d.Origin})
			}
		}
	}
	rows = check.MergeRows(rows)
	strong := check.NewNoRedirect(rows)

	// Step 2: the rank of 9.1 item 3 for the domains of the others, then their import rows.
	sent := check.NewSet()
	for _, sn := range in.Sentinels {
		if check.IsCanonical(sn.Host) {
			sent.Add(sn.Host)
		}
	}
	for _, s := range states {
		if s.cs.Iranian {
			continue
		}
		kept := s.own[:0]
		for _, d := range s.own {
			if strong.StrongCovers(d.Pattern) {
				rep.OwnDrops.add("rank", s.cs.Slug+" "+d.Pattern, check.MaxSamples)
				continue
			}
			// Only a service the base dropped has an import domain among its own (8.6): it is an import row that was stored with the service. It
			// gets the drops of item 3 again, since the lists that judged it may have changed since, and it stays an import domain, so that it does not
			// take import rows off the never-proxied list as a base domain would (9.1 item 3).
			if d.Origin == check.OriginImport {
				if why := dropReason(s.cs.Slug, s.ownPat, GeoRow{Pattern: d.Pattern, Kind: d.Kind}, in, strong, sent, nil, nil); why != "" {
					rep.Drops.add(why, s.cs.Slug+" "+d.Pattern, check.MaxSamples)
					continue
				}
			}
			kept = append(kept, d)
		}
		s.own = kept
	}
	// The domains a service owns, to find the patterns that another service's import row may not take (item 3). They are the
	// effective own domains, after the admin's removes and the drops of step 1 and 2, and they hold the admin's domains as well as
	// the base's: a pattern two services carry fails S3 whichever of them added it, and the release would be refused for good.
	baseDomain := map[string][]string{} // kind domain: matches the name and below
	baseFull := map[string][]string{}   // kind full: matches the name alone
	for _, s := range states {
		for _, d := range s.own {
			if d.Kind == check.KindFull {
				baseFull[d.Pattern] = append(baseFull[d.Pattern], s.cs.Slug)
			} else {
				baseDomain[d.Pattern] = append(baseDomain[d.Pattern], s.cs.Slug)
			}
		}
	}
	exportOK := in.Export != nil
	claims := map[string][]*svcState{}
	for _, s := range states {
		if s.cs.Iranian || !exportOK {
			continue
		}
		s.fresh, s.rules = importRows(s, in, strong, sent, baseDomain, baseFull, &rep)
		for _, r := range s.fresh {
			// A pattern the service owns is not its claim, even when the admin removed it from the service: finish drops it from the
			// effective list, so a claim on it would take the name from the service the admin freed it for (S2-r2-1). The end of
			// decide makes the same cut.
			if s.ownPat[r.Pattern] {
				continue
			}
			claims[r.Pattern] = append(claims[r.Pattern], s)
		}
	}

	// Step 3: one owner per pattern (item 4).
	owner := map[string]*svcState{}
	for p, list := range claims {
		if len(list) > 1 {
			owner[p] = pickOwner(p, list)
		}
	}
	for _, s := range states {
		if len(s.fresh) == 0 {
			continue
		}
		kept := s.fresh[:0]
		for _, r := range s.fresh {
			if o, contested := owner[r.Pattern]; contested && o != s {
				rep.Drops.add("owner", s.cs.Slug+" "+r.Pattern, check.MaxSamples)
				continue
			}
			kept = append(kept, r)
		}
		s.fresh = kept
	}

	// Step 4: growth, shrink and the limits (item 5).
	decide(states, in, strong, sent, baseDomain, baseFull, &rep, exportOK)

	out := &ServicesOutput{Rows: rows, Imported: map[string][]ImportRow{}}
	for _, s := range states {
		out.Services = append(out.Services, finish(s, in))
		out.Imported[s.cs.Slug] = s.final
	}
	// It fails no check: a release refused for it would stay refused, since no later base brings its domains back.
	for _, k := range in.Kept {
		for _, sv := range out.Services {
			if sv.Slug == k.Slug && len(sv.Domains) == 0 {
				rep.OwnDrops.add("empty", sv.Slug, check.MaxSamples)
			}
		}
	}
	rep.Changed = changed(states, in.Previous)
	sort.Slice(rep.Held, func(i, j int) bool {
		if rep.Held[i].New != rep.Held[j].New {
			return rep.Held[i].New > rep.Held[j].New
		}
		return rep.Held[i].Slug < rep.Held[j].Slug
	})
	if len(rep.Held) > keptTop {
		rep.Held = rep.Held[:keptTop]
	}
	sort.Strings(rep.MissingLists)
	out.Report = rep
	return out
}

// ownDomains resolves the base and admin domains of a service: the admin's rows win over the base's, a `domain` row over a
// `full` one of the same pattern (8.2, last paragraph), then the admin's removes, the denylist and the public suffixes apply.
func ownDomains(s *svcState, in ServiceInput, rep *ServicesReport) {
	s.meta = map[string]DomainMeta{}
	s.ownPat = map[string]bool{}
	s.basePat = map[string]bool{}
	removed := map[string]bool{}
	for _, p := range in.Over.DomainRemove[s.cs.Slug] {
		removed[p] = true
	}
	var all []check.Domain
	for _, d := range s.cs.Domains {
		all = append(all, d)
	}
	for _, d := range in.Over.DomainAdd[s.cs.Slug] {
		d.Origin = check.OriginAdmin
		all = append(all, d)
	}
	if s.b != nil {
		for _, d := range s.b.Domains {
			s.meta[d.Pattern] = DomainMeta{Source: d.Source, License: d.License, Evidence: d.Evidence}
		}
	}
	rank := func(o check.Origin) int {
		if o == check.OriginAdmin {
			return 0
		}
		return 1
	}
	by := map[string]check.Domain{}
	for _, d := range all {
		s.ownPat[d.Pattern] = true
		if d.Origin == check.OriginBase {
			s.basePat[d.Pattern] = true
		}
		cur, ok := by[d.Pattern]
		switch {
		case !ok, rank(d.Origin) < rank(cur.Origin):
			by[d.Pattern] = d
		case rank(d.Origin) == rank(cur.Origin) && d.Kind == check.KindDomain:
			cur.Kind = check.KindDomain
			by[d.Pattern] = cur
		}
	}
	s.own = nil
	for _, p := range sortedKeys(by) {
		d := by[p]
		switch {
		case removed[p]:
			continue
		case in.Denylist.Covers(p):
			rep.OwnDrops.add("denylist", s.cs.Slug+" "+p, check.MaxSamples)
			continue
		case check.IsPublicSuffix(p):
			rep.OwnDrops.add("suffix", s.cs.Slug+" "+p, check.MaxSamples)
			continue
		}
		s.own = append(s.own, d)
	}
}

// dropReason applies item 3 to one rule of a service's lists and returns the rule that drops it, or "".
func dropReason(slug string, own map[string]bool, r GeoRow, in ServiceInput, strong *check.NoRedirect, sent *check.Set,
	baseDomain, baseFull map[string][]string) string {
	p := r.Pattern
	switch {
	case in.Denylist.Covers(p):
		return "denylist"
	case check.IsPublicSuffix(p):
		return "suffix"
	case check.UnderIR(p):
		return "tld"
	case in.Protected.Related(p):
		return "protected"
	case strong.StrongRelated(p):
		return "no_redirect"
	case in.Parents.Has(p):
		return "parent"
	}
	if sent.Len() > 0 && (r.Kind == check.KindFull && sent.Has(p) || r.Kind == check.KindDomain && sent.HasBelow(p)) {
		for _, sn := range in.Sentinels {
			if matchesHost(p, r.Kind == check.KindFull, sn.Host) && !contains(sn.Services, slug) {
				return "sentinel"
			}
		}
	}
	if !own[p] {
		foreign := func(list []string) bool {
			for _, o := range list {
				if o != slug {
					return true
				}
			}
			return false
		}
		if foreign(baseDomain[p]) || foreign(baseFull[p]) {
			return "other_base"
		}
		if suffixes(p, func(q string) bool { return q != p && foreign(baseDomain[q]) }) {
			return "other_base"
		}
	}
	return ""
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// importRows reads the rules of the service's geosite lists (item 2 is done by the export) and applies item 3. It also returns
// the number of rules the lists hold, which decides a contested pattern (item 4).
func importRows(s *svcState, in ServiceInput, strong *check.NoRedirect, sent *check.Set, baseDomain, baseFull map[string][]string,
	rep *ServicesReport) ([]ImportRow, int) {
	if s.b == nil {
		return nil, 0
	}
	byPattern := map[string]check.DomainKind{}
	rules := 0
	for _, l := range s.b.Geosite {
		if !in.Export.Present[l] {
			rep.MissingLists = append(rep.MissingLists, s.cs.Slug+": "+l)
			continue
		}
		for _, r := range in.Export.Lists[l] {
			rules++
			if why := dropReason(s.cs.Slug, s.ownPat, r, in, strong, sent, baseDomain, baseFull); why != "" {
				rep.Drops.add(why, s.cs.Slug+" "+r.Pattern, check.MaxSamples)
				continue
			}
			// One pattern is one row of two rules `domain`: a `domain` rule wins over a `full` one.
			if k, ok := byPattern[r.Pattern]; !ok || (k == check.KindFull && r.Kind == check.KindDomain) {
				byPattern[r.Pattern] = r.Kind
			}
		}
	}
	rows := make([]ImportRow, 0, len(byPattern))
	for _, p := range sortedKeys(byPattern) {
		rows = append(rows, ImportRow{Kind: byPattern[p], Pattern: p})
	}
	return rows, rules
}

// pickOwner chooses the one service of several that claim a pattern (8.2 item 4): the one a base row names, else the one whose
// lists hold the fewest rules, else the lowest wire id.
func pickOwner(p string, list []*svcState) *svcState {
	best := list[0]
	better := func(a, b *svcState) bool {
		if a.basePat[p] != b.basePat[p] {
			return a.basePat[p]
		}
		if a.rules != b.rules {
			return a.rules < b.rules
		}
		return a.wire < b.wire
	}
	for _, c := range list[1:] {
		if better(c, best) {
			best = c
		}
	}
	return best
}

func diff(a, b []ImportRow) (onlyA, onlyB []string) {
	inB := map[string]bool{}
	for _, r := range b {
		inB[r.line()] = true
	}
	inA := map[string]bool{}
	for _, r := range a {
		inA[r.line()] = true
		if !inB[r.line()] {
			onlyA = append(onlyA, r.line())
		}
	}
	for _, r := range b {
		if !inA[r.line()] {
			onlyB = append(onlyB, r.line())
		}
	}
	sort.Strings(onlyA)
	sort.Strings(onlyB)
	return
}

func head(l []string, n int) []string {
	if len(l) > n {
		return l[:n]
	}
	return l
}

// decide applies 8.2 item 5. A service that would grow or shrink too much, or that the limits of 14 cut, keeps its previous rows
// (those that items 3 and 4 still leave it) unless the admin took the new ones by their digest.
func decide(states []*svcState, in ServiceInput, strong *check.NoRedirect, sent *check.Set, baseDomain, baseFull map[string][]string,
	rep *ServicesReport, exportOK bool) {
	heldBy := map[string]*Held{}
	// oldRows are the previous rows of a service that item 3 still leaves it.
	oldRows := func(s *svcState) []ImportRow {
		var rows []ImportRow
		for _, r := range in.Previous[s.cs.Slug] {
			g := GeoRow{Pattern: r.Pattern, Kind: r.Kind}
			if dropReason(s.cs.Slug, s.ownPat, g, in, strong, sent, baseDomain, baseFull) == "" {
				rows = append(rows, r)
			}
		}
		return rows
	}
	for _, s := range states {
		if s.cs.Iranian {
			continue
		}
		if !exportOK {
			// No export: nothing can be said about the rows, so the previous ones stand.
			s.final = oldRows(s)
			continue
		}
		old := in.Previous[s.cs.Slug]
		s.final = s.fresh
		if len(old) == 0 {
			continue
		}
		added, removed := diff(s.fresh, old)
		grow := len(added)*100 > changePercent*len(old) && len(added) >= growMinRows
		shrink := len(removed)*100 > changePercent*len(old) && len(removed) >= shrinkMinRows
		if !grow && !shrink {
			continue
		}
		dig := rowDigest(s.fresh)
		if in.Take[s.cs.Slug] == dig {
			continue
		}
		reason := "growth"
		if shrink {
			reason = "shrink"
		}
		s.final = oldRows(s)
		h := &Held{Slug: s.cs.Slug, Reason: reason, Old: len(old), New: len(s.fresh), Added: head(added, heldSample),
			Removed: head(removed, heldSample), RowsSHA256: dig}
		heldBy[s.cs.Slug] = h
	}
	// The limits: a service over its own, then all of them over theirs, base and admin rows first, then by wire id.
	total := 0
	for _, s := range states {
		total += len(s.own)
	}
	for _, s := range states {
		if s.cs.Iranian || !exportOK {
			total += len(s.final)
			continue
		}
		n := newRowsOutside(s, s.final)
		over := len(s.own)+n > source.MaxServiceDomains || total+n > source.MaxServiceDomainsTotal
		if over {
			prev := oldRows(s)
			if len(prev) > 0 && len(s.own)+len(prev) <= source.MaxServiceDomains && total+len(prev) <= source.MaxServiceDomainsTotal {
				s.final = prev
			} else {
				s.final = nil
			}
			old := in.Previous[s.cs.Slug]
			added, removed := diff(s.fresh, old)
			if h := heldBy[s.cs.Slug]; h != nil {
				h.Reason = "limit"
			} else {
				heldBy[s.cs.Slug] = &Held{Slug: s.cs.Slug, Reason: "limit", Old: len(old), New: len(s.fresh), Added: head(added, heldSample),
					Removed: head(removed, heldSample), RowsSHA256: rowDigest(s.fresh)}
			}
			n = newRowsOutside(s, s.final)
		}
		total += n
	}
	for _, h := range heldBy {
		rep.Held = append(rep.Held, *h)
	}
	// A kept previous row may be claimed by another service's final row, which item 3 and 4 judged without it: a held service's
	// rows are its previous ones, and the other service may hold the pattern by its fresh ones. Item 4 decides it again over the
	// final rows of every service (the one a base row names, else the fewest rules, else the lowest wire id), so no pattern has two
	// owners in the effective lists.
	claimants := map[string][]*svcState{}
	ownedBy := map[string]string{}
	for _, s := range states {
		for _, d := range s.own {
			ownedBy[d.Pattern] = s.cs.Slug
		}
	}
	for _, s := range states {
		for _, r := range s.final {
			if !s.ownPat[r.Pattern] { // a row of a pattern the service owns is not an import row (finish skips it)
				claimants[r.Pattern] = append(claimants[r.Pattern], s)
			}
		}
	}
	lost := map[*svcState]map[string]bool{}
	for _, p := range sortedKeys(claimants) {
		list := claimants[p]
		if _, owned := ownedBy[p]; owned {
			// Defence in depth: item 3 already drops a row equal to another service's own domain, and a claimant never owns it.
			for _, s := range list {
				markLost(lost, s, p)
			}
			continue
		}
		if len(list) > 1 {
			win := pickOwner(p, list)
			for _, s := range list {
				if s != win {
					markLost(lost, s, p)
				}
			}
		}
	}
	for _, s := range states {
		if len(lost[s]) == 0 {
			continue
		}
		kept := make([]ImportRow, 0, len(s.final))
		for _, r := range s.final {
			if lost[s][r.Pattern] {
				rep.Drops.add("owner", s.cs.Slug+" "+r.Pattern, check.MaxSamples)
				continue
			}
			kept = append(kept, r)
		}
		s.final = kept
	}
}

func markLost(lost map[*svcState]map[string]bool, s *svcState, p string) {
	if lost[s] == nil {
		lost[s] = map[string]bool{}
	}
	lost[s][p] = true
}

// newRowsOutside counts the rows that add a domain: a pattern a service owns already is one row (the admin's, else the base's).
func newRowsOutside(s *svcState, rows []ImportRow) int {
	n := 0
	for _, r := range rows {
		if !s.ownPat[r.Pattern] {
			n++
		}
	}
	return n
}

// finish makes the effective list of a service: its own domains and the import rows that are not its own, less the admin's removes.
func finish(s *svcState, in ServiceInput) Service {
	removed := map[string]bool{}
	for _, p := range in.Over.DomainRemove[s.cs.Slug] {
		removed[p] = true
	}
	out := Service{Service: s.cs, Meta: s.meta}
	out.Domains = nil
	out.Domains = append(out.Domains, s.own...)
	for _, r := range s.final {
		if s.ownPat[r.Pattern] || removed[r.Pattern] {
			continue
		}
		out.Domains = append(out.Domains, check.Domain{Pattern: r.Pattern, Kind: r.Kind, Origin: check.OriginImport, State: check.StateUnknown})
	}
	sort.Slice(out.Domains, func(i, j int) bool { return out.Domains[i].Pattern < out.Domains[j].Pattern })
	if s.b != nil {
		out.Risk, out.AllowedRegions, out.Geosite = s.b.Risk, s.b.AllowedRegions, s.b.Geosite
	}
	return out
}

func changed(states []*svcState, previous map[string][]ImportRow) []Change {
	var out []Change
	for _, s := range states {
		a, r := diff(s.final, previous[s.cs.Slug])
		if len(a)+len(r) > 0 {
			out = append(out, Change{Slug: s.cs.Slug, Added: len(a), Removed: len(r)})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		x, y := out[i].Added+out[i].Removed, out[j].Added+out[j].Removed
		if x != y {
			return x > y
		}
		return out[i].Slug < out[j].Slug
	})
	if len(out) > changedTop {
		out = out[:changedTop]
	}
	return out
}
