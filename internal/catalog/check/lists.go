package check

import (
	"errors"
	"sort"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

// ListKind names the lists an admin or a base writes (15.1).
type ListKind string

const (
	ListService    ListKind = "service" // the domains of a service
	ListProtected  ListKind = "protected"
	ListNoRedirect ListKind = "no-redirect"
	ListDenylist   ListKind = "infra-denylist"
)

// The two refusals of the pattern rule of 15.1, as the routes name them.
var (
	ErrPatternInvalid = errors.New("pattern_invalid")
	ErrTLDRule        = errors.New("tld_rule")
)

// Pattern is the pattern rule of 15.1 for one row of a list: a canonical name of at least two labels, not an ICANN public
// suffix unless it is under .ir or .ایران (com would empty a table, while gov.ir is a suffix that 9.2 protects), and for the
// never-proxied list at most 8 labels and not under the two TLDs, which the TLD rule covers already. A service domain is a
// list row of kind ListService; S3 judges its public suffixes separately, in both sections.
func Pattern(p string, kind ListKind) error {
	if !IsCanonical(p) || LabelCount(p) < 2 {
		return ErrPatternInvalid
	}
	if IsICANNSuffix(p) && !UnderIR(p) {
		return ErrPatternInvalid
	}
	if kind == ListNoRedirect {
		if LabelCount(p) > source.MaxNoRedirectLabels {
			return ErrPatternInvalid
		}
		if UnderIR(p) {
			return ErrTLDRule
		}
	}
	return nil
}

// ImportContext is what the import of 9.1 item 2 needs besides the name.
type ImportContext struct {
	// Denylist is the infrastructure denylist: a name equal to or under a member is left out.
	Denylist *Set
	// Deny is no-redirect-deny.txt, the sanction lists and the Persian media abroad: equal or under is left out.
	Deny *Set
}

// ImportOutcome says what the import of one name came to.
type ImportOutcome string

const (
	ImportRow      ImportOutcome = "row"
	ImportTLD      ImportOutcome = "tld"      // under .ir or .ایران: the TLD rule covers it
	ImportLabels   ImportOutcome = "labels"   // more than 8 labels
	ImportAF       ImportOutcome = "af"       // under .af
	ImportDenylist ImportOutcome = "denylist" // the infrastructure denylist
	ImportDeny     ImportOutcome = "deny"     // no-redirect-deny.txt
	ImportSuffix   ImportOutcome = "suffix"   // a public suffix, ICANN or private
	ImportInvalid  ImportOutcome = "invalid"  // not a canonical name of two labels
)

// ClassifyImport turns a name of bootmortis or geosite/category-ir into a row of the never-proxied list (9.1 item 2). A
// registrable name of the ICANN section, or www. of it, becomes a domain row for the registrable name; any other name is a
// host row. Being filtered in Iran is never a reason to leave a name out, so nothing here looks at it.
func ClassifyImport(name string, ctx ImportContext) (Row, ImportOutcome) {
	if !IsCanonical(name) || LabelCount(name) < 2 {
		return Row{}, ImportInvalid
	}
	if UnderIR(name) {
		return Row{}, ImportTLD
	}
	if Under(name, "af") {
		return Row{}, ImportAF
	}
	if LabelCount(name) > source.MaxNoRedirectLabels {
		return Row{}, ImportLabels
	}
	if IsPublicSuffix(name) {
		return Row{}, ImportSuffix
	}
	if ctx.Denylist.Covers(name) {
		return Row{}, ImportDenylist
	}
	if ctx.Deny.Covers(name) {
		return Row{}, ImportDeny
	}
	suf, icann := publicsuffix.PublicSuffix(name)
	registrable := ""
	if icann && LabelCount(name) == LabelCount(suf)+1 {
		registrable = name
	} else if rest, ok := strings.CutPrefix(name, "www."); ok && icann && LabelCount(rest) == LabelCount(suf)+1 {
		registrable = rest
	}
	// A registrable name of a private suffix (foo.blogspot.com) is a host: the suffix is no brand's own domain, and a domain
	// row would cover every other tenant of the platform.
	if registrable != "" {
		if ctx.Denylist.Covers(registrable) || ctx.Deny.Covers(registrable) {
			return Row{}, ImportDeny
		}
		return Row{Pattern: registrable, Scope: ScopeDomain, Origin: OriginImport}, ImportRow
	}
	return Row{Pattern: name, Scope: ScopeHost, Origin: OriginImport}, ImportRow
}

func originRank(o Origin) int {
	switch o {
	case OriginBase:
		return 0
	case OriginAdmin:
		return 1
	}
	return 2
}

// MergeRows makes one row of the rows that share a pattern (9.1 item 2): the scope is domain if any of them has it, and the
// origin is the first of base, admin and import. The result is sorted by pattern.
func MergeRows(rows []Row) []Row {
	by := map[string]Row{}
	for _, r := range rows {
		cur, ok := by[r.Pattern]
		if !ok {
			by[r.Pattern] = r
			continue
		}
		if r.Scope == ScopeDomain {
			cur.Scope = ScopeDomain
		}
		if originRank(r.Origin) < originRank(cur.Origin) {
			cur.Origin = r.Origin
		}
		by[r.Pattern] = cur
	}
	out := make([]Row, 0, len(by))
	for _, r := range by {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Pattern < out[j].Pattern })
	return out
}
