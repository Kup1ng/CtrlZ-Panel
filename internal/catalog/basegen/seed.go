package basegen

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"
)

// seedData is what a base takes from migrations/seed.
type seedData struct {
	// rows are the never-proxied rows a new panel holds.
	rows []seedRow
	// services are the three seeded services a variant names, lowest wire id first: the probe's, Held's and BuildFail's.
	services [3]seedService
}

type seedRow struct{ pattern, scope string }

type seedService struct {
	slug   string
	wireID uint32
}

// The files of the seed, and the columns of catalog_service this reads. The order of the columns is the file's own `columns` list,
// which is looked up by name so that a column added to the seed moves nothing here.
const (
	seedServices   = "catalog_service.json"
	seedNoRedirect = "catalog_no_redirect_domain.json"
)

type seedFile struct {
	Columns []string `json:"columns"`
	Rows    [][]any  `json:"rows"`
}

func readSeedFile(seed fs.FS, name string, columns ...string) (rows []map[string]any, err error) {
	b, err := fs.ReadFile(seed, name)
	if err != nil {
		return nil, fmt.Errorf("basegen: the seed: %w", err)
	}
	var doc seedFile
	if err := json.Unmarshal(b, &doc); err != nil || len(doc.Rows) == 0 {
		return nil, fmt.Errorf("basegen: %s of the seed holds no rows", name)
	}
	for _, c := range columns {
		if !slices.Contains(doc.Columns, c) {
			return nil, fmt.Errorf("basegen: %s of the seed has no column %s", name, c)
		}
	}
	for _, r := range doc.Rows {
		if len(r) != len(doc.Columns) {
			return nil, fmt.Errorf("basegen: %s of the seed has a row of another width than its columns", name)
		}
		m := make(map[string]any, len(r))
		for i, c := range doc.Columns {
			m[c] = r[i]
		}
		rows = append(rows, m)
	}
	return rows, nil
}

func readSeed(seed fs.FS) (*seedData, error) {
	out := &seedData{}
	nr, err := readSeedFile(seed, seedNoRedirect, "pattern", "scope")
	if err != nil {
		return nil, err
	}
	for _, r := range nr {
		pattern, _ := r["pattern"].(string)
		scope, _ := r["scope"].(string)
		if pattern == "" || scope == "" {
			return nil, errors.New("basegen: a never-proxied row of the seed is not a pattern and a scope")
		}
		out.rows = append(out.rows, seedRow{pattern, scope})
	}
	svc, err := readSeedFile(seed, seedServices, "slug", "wire_id", "risk_flag", "allowed_regions", "redirect_allowed")
	if err != nil {
		return nil, err
	}
	// A service a profile may simply block everywhere: redirected allowed (so not Iranian), no risk flag and no regional limit.
	var found []seedService
	for _, r := range svc {
		slug, _ := r["slug"].(string)
		id, _ := r["wire_id"].(float64)
		risk, _ := r["risk_flag"].(bool)
		redirect, _ := r["redirect_allowed"].(bool)
		if slug == "" || id < 1 || !redirect || risk || r["allowed_regions"] != nil {
			continue
		}
		found = append(found, seedService{slug, uint32(id)})
	}
	if len(found) < len(out.services) {
		return nil, errors.New("basegen: the seed holds too few services that may be redirected")
	}
	slices.SortFunc(found, func(a, b seedService) int { return int(a.wireID) - int(b.wireID) })
	copy(out.services[:], found)
	return out, nil
}
