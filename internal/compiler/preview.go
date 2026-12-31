package compiler

import (
	"fmt"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/locations"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The filter mode preview builds a profile with the compiler's own function, once as stored and once with another mode of one filter
// (docs/specs/p5-analytics.md 9.2 step 3), so it judges names against the blob a node would get and not against a second reading of
// the rows. These helpers only read one profile's input in the caller's transaction and change one filter row of it.

// ReadProfile reads everything one profile compiles from, in the caller's transaction (a read-only one is enough). found is false for
// a profile that is not the tenant's. The statements read the content of every profile of the tenant and keep this one's rows: the
// folders, services, filters and options of a tenant are small next to its rules, which are read for this profile alone. A branded
// block page is not read, so the blob has no page hash: no name is judged by the page.
func ReadProfile(t store.Tx, id uuid.UUID) (pd *ProfileData, maps *store.CompilerMaps, found bool, err error) {
	ps, err := t.CompilerProfiles()
	if err != nil {
		return nil, nil, false, err
	}
	pd = &ProfileData{ID: id, Folders: map[uuid.UUID]store.FolderRow{}}
	for i := range ps {
		if ps[i].ID == id {
			found = true
			if ps[i].DisabledUntil != nil {
				pd.DisabledUntil = ps[i].DisabledUntil.Unix()
			}
		}
	}
	if !found {
		return nil, nil, false, nil
	}
	m, err := t.CompilerMaps()
	if err != nil {
		return nil, nil, false, err
	}
	folders, err := t.CompilerFolders()
	if err != nil {
		return nil, nil, false, err
	}
	for i := range folders {
		if folders[i].ProfileID == id {
			pd.Folders[folders[i].ID] = folders[i].FolderRow
		}
	}
	services, err := t.CompilerServices()
	if err != nil {
		return nil, nil, false, err
	}
	for i := range services {
		if services[i].ProfileID == id {
			pd.Services = append(pd.Services, services[i].ServiceRow)
		}
	}
	filters, err := t.CompilerFilters()
	if err != nil {
		return nil, nil, false, err
	}
	for i := range filters {
		if filters[i].ProfileID == id {
			pd.Filters = append(pd.Filters, filters[i].FilterRow)
		}
	}
	options, err := t.CompilerOptions()
	if err != nil {
		return nil, nil, false, err
	}
	for i := range options {
		if options[i].ProfileID == id {
			o := options[i].OptionsRow
			pd.Options = &o
		}
	}
	if pd.Rules, err = t.CompilerRulesOf(id); err != nil {
		return nil, nil, false, err
	}
	snap, err := (locations.Store{}).Snapshot(t)
	if err != nil {
		return nil, nil, false, err
	}
	// Every Endpoint is on the global pair in v1 (D30), as in CompileTenant.
	pd.Locs = &ProfileLocs{Snap: snap, Allowed: locations.AllowedOn(snap, []store.Pair{{}}), Regions: m.Regions}
	return pd, &m, true, nil
}

// WithFilter returns a copy of the profile's input in which one filter is switched on with the given mode ("" for a filter that has one
// mode) or off. The rows of the original are not touched.
func (p *ProfileData) WithFilter(filter string, enabled bool, mode string) *ProfileData {
	c := *p
	c.Filters = make([]store.FilterRow, 0, len(p.Filters)+1)
	seen := false
	for _, f := range p.Filters {
		if f.FilterID == filter {
			f = store.FilterRow{FilterID: filter, Enabled: enabled, Mode: mode}
			seen = true
		}
		c.Filters = append(c.Filters, f)
	}
	if !seen {
		c.Filters = append(c.Filters, store.FilterRow{FilterID: filter, Enabled: enabled, Mode: mode})
	}
	return &c
}

// FilterWires lists the table wire ids (filter wire << 16 | mode wire) of the filters the input switches on, so a caller opens the tables
// the blob will be judged against. A filter or mode the maps do not know is an error: CompileProfile would refuse the same row.
func (p *ProfileData) FilterWires(m *store.CompilerMaps) ([]uint32, error) {
	var out []uint32
	for _, f := range p.Filters {
		if !f.Enabled {
			continue
		}
		fw, ok := m.Filters[f.FilterID]
		if !ok {
			return nil, fmt.Errorf("%w: unknown filter", ErrProfile)
		}
		mw, ok := filterMode(m.Modes[f.FilterID], f.Mode)
		if !ok {
			return nil, fmt.Errorf("%w: unknown filter mode", ErrProfile)
		}
		out = append(out, uint32(fw)<<16|uint32(mw))
	}
	return out, nil
}

// SourceGeo says whether the input has an enabled rule that names the source country (the `#CC` form): only then does the preview ask the
// log for the country of each client.
func (p *ProfileData) SourceGeo() bool {
	for i := range p.Rules {
		if p.Rules[i].Enabled && p.Rules[i].MatchKind == "src_cc" {
			return true
		}
	}
	return false
}
