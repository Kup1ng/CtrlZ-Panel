package build

import (
	"context"
	"io"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/parse"
)

// GeoRow is one rule of a list of the geosite export that a service may import (8.2 item 2): a `domain:` rule (kind domain) or a
// `full:` rule (kind full).
type GeoRow struct {
	Pattern string
	Kind    check.DomainKind
}

// Export holds the rules of the lists that services name, read once from the export (the rest of the export is not held, since
// it is 100 MB of text of which a service reads a few lists).
type Export struct {
	// Lists maps a list name to its rules after item 2: no `ads` attribute, no keyword, no regexp, no name that is not canonical.
	Lists map[string][]GeoRow
	// Left counts what item 2 dropped, per rule name: ads, keyword, regexp, bad. The names of the keyword and regexp rules go
	// to the report for a person, as 8.2 item 2 says.
	Left DropMap
	// Present says which wanted lists the export had. A service that names a list the export lacks is reported, since a list that
	// vanished from upstream would otherwise look like a list with no rules.
	Present map[string]bool
}

// ReadExport reads the export (gzip already removed) and keeps the lists in want. It is parse.Geosite under the export's Spec, so
// the byte and rule limits stop it while it streams. A list of the export that no service names is read for its shape only.
func ReadExport(ctx context.Context, r io.Reader, spec parse.Spec, want map[string]bool) (*Export, error) {
	ex := &Export{Lists: map[string][]GeoRow{}, Left: DropMap{}, Present: map[string]bool{}}
	for l := range want {
		ex.Lists[l] = nil
	}
	_, err := parse.Geosite(ctx, r, spec, func(list string, rule *parse.GeoRule) error {
		if !want[list] {
			return nil
		}
		if rule == nil {
			ex.Present[list] = true
			return nil
		}
		switch {
		case rule.Kind == parse.GeoKeyword:
			ex.Left.add("keyword", list+": "+rule.Raw, check.MaxSamples)
		case rule.Kind == parse.GeoRegexp:
			ex.Left.add("regexp", list+": "+rule.Raw, check.MaxSamples)
		case rule.Bad:
			ex.Left.add("bad", list, check.MaxSamples)
		case rule.HasAttr("ads"):
			ex.Left.add("ads", rule.Name.String(), check.MaxSamples)
		case rule.Short:
			// A single label is a public suffix or nothing; item 3 would drop it, and keeping it out here saves holding it.
			ex.Left.add("short", rule.Name.String(), check.MaxSamples)
		default:
			k := check.KindDomain
			if rule.Kind == parse.GeoFull {
				k = check.KindFull
			}
			ex.Lists[list] = append(ex.Lists[list], GeoRow{Pattern: rule.Name.String(), Kind: k})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ex, nil
}
