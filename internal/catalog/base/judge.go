package base

import (
	"fmt"
	"strings"
	"time"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
)

// CheckedAgeLimit is how old the answer of a domain check may be in a base (8.1, "at most 90 days old").
const CheckedAgeLimit = 90 * 24 * time.Hour

// JudgeInput is what a base is judged against.
type JudgeInput struct {
	Base *Base
	// History is every slug and wire id the panel ever had (SC 9.5), so the base cannot give an old id to another slug. Offline
	// it is made from the previous base.
	History []check.HistoryEntry
	// Now is the database clock (RULES clock-source); the package reads no clock of its own.
	Now time.Time
	// Lab turns the floors of S11 off, as a lab build does.
	Lab bool
	// Brands are the slugs of iran-brands.json, set only offline (S4).
	Brands []string
	// ExtraNoRedirect is the number of never-proxied rows that stand beside the base's (the admin's, and the import's once a
	// base is accepted on a panel): a base is refused when it takes the limit of 14 together with them (8.1).
	ExtraNoRedirect int
	// Filters, when set, is the list of filter ids a sentinel may name.
	Filters []string
}

// Judgement is the outcome of judging a base.
type Judgement struct {
	// Lines are the lines of 8.7 that a base alone can answer, plus `base` (the shape of the files) and `limits` (14).
	Lines []check.Result
	// Rows is the never-proxied list the base gives: its rows and the domains of its Iranian services (9.1 item 1).
	Rows []check.Row
}

// Refused reports whether a line that stops a base failed: every Required line, and the limits.
func (j Judgement) Refused() bool {
	for _, l := range j.Lines {
		if l.Failed() && (l.Required || l.ID == "limits") {
			return true
		}
	}
	return false
}

// CanonicalSet returns the canonical members of a list as a set, and the lines that are not canonical or appear twice, so a base
// with a bad line is reported whole instead of failing at the first line.
func CanonicalSet(list []string) (set *check.Set, bad []string) {
	set = check.NewSet()
	seen := map[string]bool{}
	for _, l := range list {
		if !check.IsCanonical(l) {
			bad = append(bad, fmt.Sprintf("%q is not a canonical name", l))
			continue
		}
		if seen[l] {
			bad = append(bad, fmt.Sprintf("%s appears twice", l))
			continue
		}
		seen[l] = true
		set.Add(l)
	}
	return set, bad
}

// BuiltRows returns the never-proxied rows of a base: its own rows with the domains of its Iranian services that are not under
// the two TLDs, which they already have (9.1 item 1). A domain of kind `domain` is a `domain` row, a `full` one a `host` row.
// Rows of one pattern are one row (MergeRows). Patterns that are not canonical are left out; the line `base` reports them.
func (b *Base) BuiltRows() []check.Row {
	var rows []check.Row
	for _, r := range b.NoRedirect {
		if check.IsCanonical(r.Row.Pattern) {
			rows = append(rows, r.Row)
		}
	}
	for _, s := range b.Services {
		if !s.Iranian {
			continue
		}
		for _, d := range s.Domains {
			if !check.IsCanonical(d.Pattern) || check.UnderIR(d.Pattern) {
				continue
			}
			sc := check.ScopeHost
			if d.Kind == check.KindDomain {
				sc = check.ScopeDomain
			}
			rows = append(rows, check.Row{Pattern: d.Pattern, Scope: sc, Origin: check.OriginBase})
		}
	}
	return check.MergeRows(rows)
}

// Judge applies the lines of 8.7 that decide whether a base is accepted (8.1).
func Judge(in JudgeInput) Judgement {
	b := in.Base
	var services []check.Service
	for _, s := range b.Services {
		services = append(services, s.Check())
	}
	denylist, _ := CanonicalSet(b.Denylist)
	protected, _ := CanonicalSet(b.Protected)
	rows := b.BuiltRows()
	nr := check.NewNoRedirect(rows)

	var patterns []string
	for _, r := range b.NoRedirect {
		patterns = append(patterns, r.Row.Pattern)
	}
	lists := map[check.ListKind][]string{
		check.ListProtected: b.Protected, check.ListNoRedirect: patterns, check.ListDenylist: b.Denylist,
	}

	var lines []check.Result
	lines = append(lines, check.S1(services, in.History))
	lines = append(lines, check.S2(services, b.Losses))
	lines = append(lines, check.S3(check.S3Input{Services: services, Denylist: denylist, Base: true, Lists: lists}))
	lines = append(lines, check.S4(check.S4Input{Services: services, NoRedirect: nr, Brands: in.Brands}))
	lines = append(lines, check.S5(check.S5Input{Services: services, NoRedirect: nr, Protected: protected}))
	lines = append(lines, check.S7(services))
	keys := make([]string, 0, len(rows))
	for _, r := range rows {
		keys = append(keys, r.Key())
	}
	lines = append(lines, check.S11(check.S11Input{
		NeverProxied: len(rows) + in.ExtraNoRedirect, Protected: protected.Len(), Denylist: denylist.Len(),
		Current: keys, Lab: in.Lab, Base: true,
	}))
	lines = append(lines, shape(in))
	lines = append(lines, check.Limits(sizes(b, len(rows)+in.ExtraNoRedirect, protected.Len(), denylist.Len())))
	return Judgement{Lines: lines, Rows: rows}
}

func sizes(b *Base, noRedirect, protected, denylist int) check.Sizes {
	s := check.Sizes{Services: len(b.Services), NoRedirect: noRedirect, Protected: protected, Denylist: denylist,
		Sentinels: len(b.Sentinels), Rewrites: len(b.Rewrites)}
	for _, sv := range b.Services {
		s.DomainsTotal += len(sv.Domains)
		s.Aliases += len(sv.Aliases)
		if len(sv.Domains) > s.MaxDomainsOfOne {
			s.MaxDomainsOfOne = len(sv.Domains)
		}
	}
	return s
}

// Sizes returns the counts of the lists of a base for the limits of 14, with the extra never-proxied rows that stand beside it.
func (b *Base) Sizes(extraNoRedirect int) check.Sizes {
	p, _ := CanonicalSet(b.Protected)
	d, _ := CanonicalSet(b.Denylist)
	return sizes(b, len(b.BuiltRows())+extraNoRedirect, p.Len(), d.Len())
}

// shape is the line `base`: what the spec requires of the files and 14 or 15.1 states for a row, which no line of 8.7 names. It
// is Required, because the build reads these files and a wrong one must not become a release: a name that is not canonical, a
// list line twice, a rewrite target outside the closed list, a sentinel that names nothing, an answer older than 90 days.
func shape(in JudgeInput) check.Result {
	b := in.Base
	r := check.Result{ID: "base", Required: true}
	add := r.Add

	for _, l := range []struct {
		name string
		list []string
	}{
		{FileProtected, b.Protected}, {FileDenylist, b.Denylist}, {FileNoRedirectDeny, b.NoRedirectDeny},
		{FileParents, b.Parents}, {FileCommon, b.Common},
	} {
		_, bad := CanonicalSet(l.list)
		for _, m := range bad {
			add("%s: %s", l.name, m)
		}
	}
	seenRow := map[string]bool{}
	for _, row := range b.NoRedirect {
		if seenRow[row.Row.Key()] {
			add("%s: %s appears twice", FileNoRedirect, row.Row.Key())
		}
		seenRow[row.Row.Key()] = true
	}
	slugs := map[string]bool{}
	for _, s := range b.Services {
		slugs[s.Slug] = true
	}
	known := map[string]bool{}
	for _, f := range in.Filters {
		known[f] = true
	}
	for _, sn := range b.Sentinels {
		if !check.IsCanonical(sn.Host) {
			add("%s: %q is not a canonical name", FileSentinels, sn.Host)
		}
		for _, sl := range sn.Services {
			if !slugs[sl] {
				add("%s: %s names the unknown service %q", FileSentinels, sn.Host, sl)
			}
		}
		for _, f := range sn.Filters {
			if len(known) > 0 && !known[f] {
				add("%s: %s names the unknown filter %q", FileSentinels, sn.Host, f)
			}
		}
	}
	rw := map[string]bool{}
	for _, w := range b.Rewrites {
		var kind policyv1.RewriteKind
		switch w.Kind {
		case RewriteSafeSearch:
			kind = policyv1.RewriteKind_REWRITE_KIND_SAFE_SEARCH
		case RewriteYouTube:
			kind = policyv1.RewriteKind_REWRITE_KIND_YOUTUBE
		default:
			add("%s: %q has kind %q", FileRewrites, w.Name, w.Kind)
			continue
		}
		if !check.IsCanonical(w.Name) {
			add("%s: %q is not a canonical name", FileRewrites, w.Name)
		}
		t, err := names.ParseUser(w.Target)
		if err != nil || !wire.IsRewriteTargetOf(kind, t) || t.String() != w.Target {
			add("%s: %s has a target outside the closed list of its kind", FileRewrites, w.Name)
		}
		k := string(w.Kind) + " " + w.Name
		if rw[k] {
			add("%s: %s appears twice", FileRewrites, w.Name)
		}
		rw[k] = true
	}
	for _, s := range b.Services {
		if s.Iranian && len(s.Geosite) > 0 {
			add("%s: an Iranian service has no geosite lists", s.Slug)
		}
		for _, c := range s.AllowedRegions {
			if len(c) != 2 || strings.ToUpper(c) != c {
				add("%s: allowed region %q", s.Slug, c)
			}
		}
		for _, g := range s.Geosite {
			// A `category-` list is a group of lists (8.2 item 2): it may feed a filter, and as a service's list it would give the service every name of the group.
			if strings.TrimSpace(g) == "" {
				add("%s: an empty geosite list name", s.Slug)
			} else if strings.HasPrefix(g, "category-") {
				add("%s: %q is a category list, not a service's", s.Slug, g)
			}
		}
		for _, d := range s.Domains {
			switch d.Checked.State {
			case check.StateAlive, check.StateDead, check.StateUnknown, "":
			default:
				add("%s: %s has the state %q", s.Slug, d.Pattern, d.Checked.State)
			}
			if d.Checked.Date == "" {
				// An answer of alive or dead with no date has no age, so the 90-day rule of 8.1 cannot hold for it.
				if d.Checked.State == check.StateAlive || d.Checked.State == check.StateDead {
					add("%s: %s is %s with no date", s.Slug, d.Pattern, d.Checked.State)
				}
				continue
			}
			day, ok := parseDay(d.Checked.Date)
			switch {
			case !ok:
				add("%s: %s has the date %q", s.Slug, d.Pattern, d.Checked.Date)
			case !in.Now.IsZero() && in.Now.Sub(day) > CheckedAgeLimit:
				add("%s: %s was checked on %s, more than 90 days ago", s.Slug, d.Pattern, d.Checked.Date)
			case !in.Now.IsZero() && day.After(in.Now.Add(24*time.Hour)):
				add("%s: %s was checked on %s, in the future", s.Slug, d.Pattern, d.Checked.Date)
			}
		}
	}
	return r.Finish()
}
