package check

import (
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/logos"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

var slugRE = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// HistoryEntry is a slug and the wire id it has ever had. The panel keeps these for good: a slug and an id never change and
// never come back (SC 9.5, 8.1).
type HistoryEntry struct {
	Slug   string
	WireID uint32
}

// S1 R: slugs, ids and categories are valid and unique, no id ever named another slug, and no base service has another id
// than before. A deprecated service stays in the list (8.6), so a slug that left is not a violation; its id is still in the
// history and cannot be reused.
func S1(services []Service, history []HistoryEntry) Result {
	r := Result{ID: "S1", Required: true}
	idOf := map[string]uint32{}
	slugOf := map[uint32]string{}
	for _, h := range history {
		idOf[h.Slug] = h.WireID
		slugOf[h.WireID] = h.Slug
	}
	seenSlug := map[string]bool{}
	seenID := map[uint32]string{}
	for _, s := range services {
		if len(s.Slug) == 0 || len(s.Slug) > 64 || !slugRE.MatchString(s.Slug) {
			r.add("%q: not a slug", s.Slug)
		}
		// "ir" is the geosite the never-proxied list and the two Iranian TLDs ride on (11.6): a service of that slug would take every geosite:ir rule
		// over as its own tag, so no service may carry it.
		if s.Slug == "ir" {
			r.add("ir: the slug is reserved for geosite:ir")
		}
		if seenSlug[s.Slug] {
			r.add("%s: slug appears twice", s.Slug)
		}
		seenSlug[s.Slug] = true
		if other, dup := seenID[s.WireID]; dup {
			r.add("%s: wire id %d is also %s's", s.Slug, s.WireID, other)
		}
		seenID[s.WireID] = s.Slug
		switch {
		case s.WireID == 0:
			r.add("%s: wire id 0", s.Slug)
		case s.Origin == OriginBase && s.WireID >= FirstAdminID:
			r.add("%s: a base id is below %d", s.Slug, FirstAdminID)
		case s.Origin == OriginAdmin && s.WireID < FirstAdminID:
			r.add("%s: an admin id starts at %d", s.Slug, FirstAdminID)
		}
		if _, ok := CategoryWire(s.Category); !ok {
			r.add("%s: category %q", s.Slug, s.Category)
		}
		if old, ok := slugOf[s.WireID]; ok && old != s.Slug {
			r.add("%s: id %d was %s's", s.Slug, s.WireID, old)
		}
		if id, ok := idOf[s.Slug]; ok && id != s.WireID {
			r.add("%s: id changed from %d to %d", s.Slug, id, s.WireID)
		}
	}
	return r.finish()
}

// countsLicences are the licences 8.3 lets a service count with (T-168).
func countsLicence(l string) bool {
	switch l {
	case "MIT", "CC0-1.0", "Unlicense", "WTFPL":
		return true
	}
	return false
}

func hasPersianLetter(s string) bool {
	for _, c := range s {
		if unicode.IsLetter(c) && unicode.Is(unicode.Arabic, c) {
			return true
		}
	}
	return false
}

// Counts reports whether a service counts by 8.3: a stable slug, an English name, a Persian name with a Persian letter, one
// of the 12 categories, an alive domain, and a source and a licence that allow its data.
func Counts(s Service) (bool, string) {
	switch {
	case !slugRE.MatchString(s.Slug):
		return false, "slug"
	case strings.TrimSpace(s.NameEN) == "":
		return false, "name_en"
	case !hasPersianLetter(s.NameFA):
		return false, "name_fa"
	case func() bool { _, ok := CategoryWire(s.Category); return !ok }():
		return false, "category"
	case strings.TrimSpace(s.Source) == "" || !countsLicence(s.Licence):
		return false, "licence"
	}
	for _, d := range s.Domains {
		if d.State == StateAlive {
			return true, ""
		}
	}
	return false, "alive_domain"
}

// S2: every base service counts (8.3), or is in accepted-losses.txt. losses maps a slug to its reason.
func S2(services []Service, losses map[string]string) Result {
	r := Result{ID: "S2"}
	for _, s := range services {
		if s.Origin != OriginBase {
			continue
		}
		if ok, why := Counts(s); !ok {
			if reason, listed := losses[s.Slug]; listed && strings.TrimSpace(reason) != "" {
				r.info("accepted_losses", 1)
				continue
			}
			r.add("%s: does not count (%s)", s.Slug, why)
		}
	}
	return r.finish()
}

// S3Input is what S3 reads.
type S3Input struct {
	Services []Service
	Denylist *Set
	// Base is true when a base is judged (8.1), not a built version: then the base's own domains may not be a public suffix,
	// no service lists a pattern twice, and every row of every list passes the pattern rule of 15.1.
	Base bool
	// Lists holds the rows of the lists, for the pattern rule of a base.
	Lists map[ListKind][]string
}

// S3 R: no effective domain is in the denylist, a public suffix of either section, or an IP; no pattern has two owners.
func S3(in S3Input) Result {
	r := Result{ID: "S3", Required: true}
	owner := map[string]string{}
	for _, s := range in.Services {
		listed := map[string]bool{}
		for _, d := range s.Domains {
			switch {
			case IsIP(d.Pattern):
				r.add("%s: %s is an IP address", s.Slug, d.Pattern)
				continue
			case d.Kind != KindDomain && d.Kind != KindFull:
				r.add("%s: %s has kind %q", s.Slug, d.Pattern, d.Kind)
			case !IsCanonical(d.Pattern):
				r.add("%s: %q is not canonical", s.Slug, d.Pattern)
				continue
			}
			if in.Denylist.Covers(d.Pattern) {
				r.add("%s: %s is in the denylist", s.Slug, d.Pattern)
			}
			if IsPublicSuffix(d.Pattern) {
				r.add("%s: %s is a public suffix", s.Slug, d.Pattern)
			}
			if prev, ok := owner[d.Pattern]; ok && prev != s.Slug {
				r.add("%s: %s is also %s's", s.Slug, d.Pattern, prev)
			}
			owner[d.Pattern] = s.Slug
			if in.Base {
				if listed[d.Pattern] {
					r.add("%s: lists %s twice", s.Slug, d.Pattern)
				}
				listed[d.Pattern] = true
				if err := Pattern(d.Pattern, ListService); err != nil {
					r.add("%s: %s: %v", s.Slug, d.Pattern, err)
				}
			}
		}
	}
	if in.Base {
		kinds := make([]string, 0, len(in.Lists))
		for k := range in.Lists {
			kinds = append(kinds, string(k))
		}
		sort.Strings(kinds)
		for _, k := range kinds {
			for _, p := range in.Lists[ListKind(k)] {
				if err := Pattern(p, ListKind(k)); err != nil {
					r.add("%s list: %s: %v", k, p, err)
				}
			}
		}
	}
	return r.finish()
}

// S4Input is what S4 reads.
type S4Input struct {
	Services []Service
	// NoRedirect is the built list of 9.1.
	NoRedirect *NoRedirect
	// Brands are the slugs of iran-brands.json; set only offline, where every brand must be an Iranian service.
	Brands []string
}

// S4 R: every domain of an Iranian service is under .ir, .ایران or the built list; no other service has a base domain there.
func S4(in S4Input) Result {
	r := Result{ID: "S4", Required: true}
	bySlug := map[string]Service{}
	for _, s := range in.Services {
		bySlug[s.Slug] = s
		for _, d := range s.Domains {
			if s.Iranian {
				if !in.NoRedirect.CoversWhole(d.Pattern, d.Kind) {
					r.add("%s: %s is not never-proxied", s.Slug, d.Pattern)
				}
				continue
			}
			if d.Origin == OriginBase && in.NoRedirect.Covers(d.Pattern) {
				r.add("%s: base domain %s is never-proxied", s.Slug, d.Pattern)
			}
		}
	}
	for _, b := range in.Brands {
		if s, ok := bySlug[b]; !ok || !s.Iranian {
			r.add("brand %s is not an Iranian service", b)
		}
	}
	return r.finish()
}

// S5Input is what S5 reads.
type S5Input struct {
	Services   []Service
	NoRedirect *NoRedirect
	// Protected is the protected list (9.2).
	Protected *Set
}

// S5 R: the ranks of 9.1 item 3 hold in the built tables. The build makes them hold, so this is a defence: a row or a domain
// that a rank should have left out is a defect of the build. For services that are not Iranian: no base or admin domain is
// covered by a base or admin row or a TLD of Iran; no import row of the list is equal to, under or above a base or admin
// domain; no import domain is equal to, under or above a protected name, a base or admin row, or lies under a TLD of Iran
// (8.2 item 3). An import row and an import domain may both stand.
func S5(in S5Input) Result {
	r := Result{ID: "S5", Required: true}
	for _, s := range in.Services {
		if s.Iranian {
			continue
		}
		for _, d := range s.Domains {
			switch d.Origin {
			case OriginBase, OriginAdmin:
				if in.NoRedirect.StrongCovers(d.Pattern) {
					r.add("%s: %s is covered by a base or admin row", s.Slug, d.Pattern)
				}
				if in.NoRedirect.ImportRelated(d.Pattern) {
					r.add("%s: an import row is related to %s", s.Slug, d.Pattern)
				}
			case OriginImport:
				switch {
				case UnderIR(d.Pattern):
					r.add("%s: import domain %s is under a TLD of Iran", s.Slug, d.Pattern)
				case in.Protected.Related(d.Pattern):
					r.add("%s: import domain %s is related to a protected name", s.Slug, d.Pattern)
				case in.NoRedirect.StrongRelated(d.Pattern):
					r.add("%s: import domain %s is related to a base or admin row", s.Slug, d.Pattern)
				}
			}
		}
	}
	return r.finish()
}

// Coverage is the report of S6: names of the Control D file that match a slug or a reviewed alias.
type Coverage struct {
	PerCategory map[string]CategoryCoverage
	// Iranian lists the Iranian services in a table of their own (T-169).
	Iranian []string
}

// CategoryCoverage counts one category of the names file.
type CategoryCoverage struct {
	Total, Matched int
	Missing        []string
}

func norm(s string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(s) {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			b.WriteRune(c)
		}
	}
	return b.String()
}

// S6 reports coverage. It has no numeric floor (21 question 1) and never fails. names maps a category of the file
// ("Audio") to its service names.
func S6(services []Service, names map[string][]string) (Result, Coverage) {
	r := Result{ID: "S6"}
	have := map[string]bool{}
	cov := Coverage{PerCategory: map[string]CategoryCoverage{}}
	for _, s := range services {
		have[norm(s.Slug)] = true
		for _, a := range s.Aliases {
			have[norm(a)] = true
		}
		if s.Iranian {
			cov.Iranian = append(cov.Iranian, s.Slug)
		}
	}
	sort.Strings(cov.Iranian)
	for cat, list := range names {
		c := CategoryCoverage{Total: len(list)}
		for _, n := range list {
			if have[norm(n)] {
				c.Matched++
			} else {
				c.Missing = append(c.Missing, n)
			}
		}
		sort.Strings(c.Missing)
		cov.PerCategory[strings.ToLower(cat)] = c
		r.info("matched", c.Matched)
		r.info("missing", len(c.Missing))
	}
	return r.finish(), cov
}

// S7: no one-domain service without single_reviewed (8.4).
func S7(services []Service) Result {
	r := Result{ID: "S7"}
	for _, s := range services {
		if len(s.Domains) == 1 && !s.SingleReviewed {
			r.add("%s: one domain, not reviewed", s.Slug)
		}
	}
	return r.finish()
}

// ModeStatus is what S8 needs to know of a source.
type ModeStatus struct {
	// Accepted is true when the source has an accepted revision.
	Accepted bool
	// Enabled is false when the admin turned the source off.
	Enabled bool
}

// S8: every mode of every filter has a source with an accepted revision and an allowed licence. A source that is off does
// not count: the mode is built from its other sources (5.5).
func S8(reg *source.Registry, status map[string]ModeStatus) Result {
	r := Result{ID: "S8"}
	for _, m := range reg.Modes() {
		ok := false
		for _, id := range m.Sources {
			src, found := reg.Get(id)
			st := status[id]
			if found && st.Accepted && st.Enabled && source.AllowedLicence(src.Licence) {
				ok = true
				break
			}
		}
		if !ok {
			r.add("%s: no source with an accepted revision", m.Key)
		}
	}
	return r.finish()
}

// S9Input is what S9 reads: the held-out sample of 9.1 item 7 and the contamination sets.
type S9Input struct {
	// Sample is the held-out Iranian sites (364 in the base's eval files).
	Sample     []string
	NoRedirect *NoRedirect
	// Before is the share the previous version covered; negative when there is none.
	Before float64
	// Foreign holds the names that are not Iranian (foreign brands, sanction lists, the Persian media abroad): no row of the
	// list may be equal to or under one.
	Foreign *Set
	// Rows are the rows of the list for the contamination check.
	Rows []Row
}

// MinSample is the least share of the held-out sample the list must cover (S9).
const MinSample = 0.70

// S9: the sample is covered at least as before and at least 70%, and no row of the list is foreign. Info holds the covered
// and total counts in parts per thousand and numbers.
func S9(in S9Input) (Result, float64) {
	r := Result{ID: "S9"}
	covered := 0
	for _, n := range in.Sample {
		if in.NoRedirect.Covers(n) {
			covered++
		}
	}
	share := 0.0
	if len(in.Sample) > 0 {
		share = float64(covered) / float64(len(in.Sample))
	}
	r.info("sample", len(in.Sample))
	r.info("covered", covered)
	// An empty sample measures nothing: a missing or misread eval file must not turn the line green (S1-r1-3), so it fails
	// here and the share rules below, which would only repeat it, are skipped.
	switch {
	case len(in.Sample) == 0:
		r.add("the held-out sample is empty: nothing was measured")
	case share < MinSample:
		r.add("held-out sample covered %d of %d, under %.0f%%", covered, len(in.Sample), MinSample*100)
	}
	if len(in.Sample) > 0 && in.Before >= 0 && share+1e-9 < in.Before {
		r.add("held-out sample covered %.1f%%, was %.1f%%", share*100, in.Before*100)
	}
	for _, row := range in.Rows {
		if UnderIR(row.Pattern) {
			continue
		}
		if in.Foreign.Covers(row.Pattern) {
			r.add("foreign row %s", row.Pattern)
		}
	}
	return r.finish(), share
}

// S10: every logo has its file and manifest line, both the one a service names (`logo`) and the one the reviewed table of the icon set gives its
// id. A service with neither shows its first letter: those are counted, not failed, and so are unreviewed Persian names. available is the set of
// logo slugs the manifest has.
func S10(services []Service, available map[string]bool) Result {
	r := Result{ID: "S10"}
	table := logos.Services()
	for _, s := range services {
		icon := table[s.Slug]
		switch {
		case s.Logo != "" && !available[s.Logo]:
			r.add("%s: logo %q has no file and manifest line", s.Slug, s.Logo)
		case icon != "" && !available[icon]:
			r.add("%s: the logo table gives %q, which has no file and manifest line", s.Slug, icon)
		}
		// In the page's order (findLogo): the logo the service names, else the table's.
		if available[s.Logo] || available[icon] {
			r.info("logo_shown", 1)
		} else {
			r.info("logo_letter", 1)
		}
		if !s.NameFAReviewed {
			r.info("name_fa_unreviewed", 1)
		}
	}
	return r.finish()
}

// S11Input is what S11 reads.
type S11Input struct {
	NeverProxied, Protected, Denylist int
	// Previous and Current are the keys of the never-proxied rows of the current version and of the new one.
	Previous, Current []string
	// Lab is true in a lab build, where the floors do not apply.
	Lab bool
	// Waived is true for the first build with a revision of the three sources of 6.5's last row whose decided_by is set: a
	// person saw the rows that leave.
	Waived bool
	// Base is true when a base is judged (8.1): the 95% part is not applied, because a person sees the rows that leave.
	Base bool
}

// The floors of S11 (D31).
const (
	FloorNoRedirect = 100000
	FloorProtected  = 100
	FloorDenylist   = 50
	// KeepShare is the share of the current version's rows a new one keeps.
	KeepShare = 0.95
)

// S11 R: at least 100,000 never-proxied, 100 protected and 50 denylist rows (not in a lab build), and at least 95% of the
// current version's never-proxied rows, except for the first build with a revision a person decided.
func S11(in S11Input) Result {
	r := Result{ID: "S11", Required: true}
	if !in.Lab {
		if in.NeverProxied < FloorNoRedirect {
			r.add("%d never-proxied rows, floor %d", in.NeverProxied, FloorNoRedirect)
		}
		if in.Protected < FloorProtected {
			r.add("%d protected rows, floor %d", in.Protected, FloorProtected)
		}
		if in.Denylist < FloorDenylist {
			r.add("%d denylist rows, floor %d", in.Denylist, FloorDenylist)
		}
	}
	if len(in.Previous) > 0 && !in.Waived && !in.Base {
		cur := make(map[string]struct{}, len(in.Current))
		for _, k := range in.Current {
			cur[k] = struct{}{}
		}
		kept := 0
		for _, k := range in.Previous {
			if _, ok := cur[k]; ok {
				kept++
			}
		}
		r.info("kept", kept)
		r.info("previous", len(in.Previous))
		if float64(kept) < KeepShare*float64(len(in.Previous)) {
			r.add("%d of %d never-proxied rows kept, under %.0f%%", kept, len(in.Previous), KeepShare*100)
		}
	}
	return r.finish()
}

// Counts of the lists of the base or the build, for the limits of 14.
type Sizes struct {
	Services, DomainsTotal, MaxDomainsOfOne                       int
	NoRedirect, Protected, Denylist, Aliases, Sentinels, Rewrites int
}

// Limits checks the row limits of 14. A service past its limit is not a failure of the gate: the build keeps its import rows
// back (8.2 item 5), so the line is for a base, which is refused when it takes a limit with the admin's rows.
func Limits(s Sizes) Result {
	r := Result{ID: "limits"}
	for _, c := range []struct {
		name     string
		n, limit int
	}{
		{"services", s.Services, source.MaxServices},
		{"domains of one service", s.MaxDomainsOfOne, source.MaxServiceDomains},
		{"domains of all services", s.DomainsTotal, source.MaxServiceDomainsTotal},
		{"never-proxied rows", s.NoRedirect, source.MaxNoRedirect},
		{"protected rows", s.Protected, source.MaxProtected},
		{"denylist rows", s.Denylist, source.MaxDenylist},
		{"aliases", s.Aliases, source.MaxAliases},
		{"sentinels", s.Sentinels, source.MaxSentinels},
		{"rewrites", s.Rewrites, source.MaxRewrites},
	} {
		if c.n > c.limit {
			r.add("%s: %d, limit %d", c.name, c.n, c.limit)
		}
	}
	return r.finish()
}
