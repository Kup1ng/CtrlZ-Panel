// Package catalogfx writes a catalog version from a fixture file in the format of shared/vectors/fixtures (P4 6.3), so that
// the compiler has a catalog to carry and the nodes something to apply when no importer has run (a lab, a development panel).
//
// It is for the lab and development. The command that calls it (`ctrlz catalog load-fixture FILE`) refuses a production
// build. The fixture is made a version the way the importer makes one (p6-catalog 6.4, 6.5): a staged row, its filter tables, the
// service, category and never-proxied files (catalog_file) and the rewrites, then the release, which takes the release lock and moves the
// states. What the compiler reads from it is what it reads from a real version (11.1). A fixture filter the seed does not have is counted
// and left out, because catalog_filter_table has a foreign key to the seed's modes; a fixture with no services, categories or never-proxied
// names has no such file (a node refuses an empty never-proxied table).
//
// The file is read, not imported: shared/vectors is a test package (it holds a *testing.T runner), and no production code may
// import it.
package catalogfx

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/sysnames"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// MaxFixture bounds the file that is read.
const MaxFixture = 16 << 20

// Result says what was written.
type Result struct {
	Version  int64
	Tables   int // filter tables
	Skipped  int // filter tables left out because the seed does not have the filter or mode
	Files    int // service, category and never-proxied tables
	Rewrites int
}

// Files is where the table files go, named by their SHA-256. compiler.Artifacts satisfies it, and so does a list of stores (the command writes
// the catalogue tree of p6-catalog 3.3 and, until the hub serves from that tree, the artifacts volume it still reads).
type Files interface {
	Put(hash []byte, data []byte) error
}

// fixture is the part of a vectors fixture this loader reads. Other members (profiles, endpoints, geo) are ignored.
type fixture struct {
	Catalog struct {
		KeyHex  string `json:"key_hex"`
		Filters []struct {
			ID      uint16   `json:"id"`
			Mode    uint16   `json:"mode"`
			Domains []string `json:"domains"`
		} `json:"filters"`
		Services []struct {
			Wire    uint32   `json:"wire"`
			Domains []string `json:"domains"`
		} `json:"services"`
		Categories []struct {
			Domain string `json:"domain"`
			Mask   uint32 `json:"mask"`
			SvcCat uint8  `json:"svc_cat"`
		} `json:"categories"`
		NoRedirect []string          `json:"no_redirect"`
		SafeSearch map[string]string `json:"safe_search"`
		YouTube    map[string]string `json:"youtube"`
	} `json:"catalog"`
}

type table struct {
	filter, mode uint16
	entries      []gtable.Entry
}

// entryOf reads one fixture domain: "full:" is an exact name, "suffix:" or no prefix a suffix name.
func entryOf(d string) (gtable.Entry, error) {
	e := gtable.Entry{}
	if v, ok := strings.CutPrefix(d, "full:"); ok {
		e.Exact, d = true, v
	} else if v, ok := strings.CutPrefix(d, "suffix:"); ok {
		d = v
	}
	n, err := names.FromString(d)
	if err != nil {
		return e, fmt.Errorf("fixture domain %q: %w", d, err)
	}
	e.Name = append([]byte(nil), n.Wire()...)
	return e, nil
}

// parsed is the fixture as it becomes a version.
type parsed struct {
	key     []byte
	filters []table
	service []gtable.Entry
	cats    []gtable.Entry
	noRedir []gtable.Entry
	safe    [][2]string // name, target
	youtube [][2]string
}

// parse reads the fixture file into one table per (filter, mode) wire pair, in wire order, and the entries of the other tables.
func parse(data []byte) (p parsed, err error) {
	if len(data) > MaxFixture {
		return p, errors.New("the fixture file is too large")
	}
	var f fixture
	if err := json.Unmarshal(data, &f); err != nil {
		return p, errors.New("the fixture file is not JSON of the vectors format")
	}
	raw, err := hex.DecodeString(f.Catalog.KeyHex)
	if err != nil || len(raw) != 16 {
		return p, errors.New("the fixture's catalog key is not 16 bytes")
	}
	p.key = raw
	by := map[uint32]*table{}
	for _, fl := range f.Catalog.Filters {
		w := uint32(fl.ID)<<16 | uint32(fl.Mode)
		t := by[w]
		if t == nil {
			t = &table{filter: fl.ID, mode: fl.Mode}
			by[w] = t
		}
		for _, d := range fl.Domains {
			e, err := entryOf(d)
			if err != nil {
				return p, err
			}
			t.entries = append(t.entries, e)
		}
	}
	for _, t := range by {
		p.filters = append(p.filters, *t)
	}
	sort.Slice(p.filters, func(i, j int) bool {
		if p.filters[i].filter != p.filters[j].filter {
			return p.filters[i].filter < p.filters[j].filter
		}
		return p.filters[i].mode < p.filters[j].mode
	})
	for _, s := range f.Catalog.Services {
		for _, d := range s.Domains {
			e, err := entryOf(d)
			if err != nil {
				return p, err
			}
			e.Wire = s.Wire
			p.service = append(p.service, e)
		}
	}
	for _, c := range f.Catalog.Categories {
		e, err := entryOf(c.Domain)
		if err != nil {
			return p, err
		}
		e.Mask, e.SvcCat = c.Mask, c.SvcCat
		p.cats = append(p.cats, e)
	}
	for _, row := range f.Catalog.NoRedirect {
		text, host := strings.CutPrefix(row, "host:")
		n, err := names.FromString(text)
		if err != nil {
			return p, fmt.Errorf("fixture never-proxied name %q: %w", text, err)
		}
		p.noRedir = append(p.noRedir, gtable.Entry{Name: append([]byte(nil), n.Wire()...), Exact: host})
	}
	pairs := func(m map[string]string) (out [][2]string) {
		for k, v := range m {
			out = append(out, [2]string{k, v})
		}
		sort.Slice(out, func(i, j int) bool { return out[i][0] < out[j][0] })
		return out
	}
	p.safe, p.youtube = pairs(f.Catalog.SafeSearch), pairs(f.Catalog.YouTube)
	return p, nil
}

// Load makes the fixture in data the current catalog version. st is opened as ctrlz_worker (S, I and U on the catalog tables, and the release
// lock), and everything is one transaction: a failure leaves the old version current and no staged row. Files are written before the row that
// names them, so a row with no file never exists; a file with no row is only space, and the worker's hourly step deletes it.
func Load(ctx context.Context, st *store.Store, files Files, data []byte) (Result, error) {
	p, err := parse(data)
	if err != nil {
		return Result{}, err
	}
	var res Result
	err = st.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		res = Result{}
		sys := int64(sysnames.Version)
		if res.Version, err = g.CatalogVersionStage(p.key, &sys, "fixture", []byte(`{}`)); err != nil {
			return err
		}
		version := uint64(res.Version)
		build := func(kind gtable.Kind, entries []gtable.Entry) (b, sum []byte, err error) {
			b, err = (&gtable.Builder{Kind: kind, CatalogVersion: version, Key: [16]byte(p.key), Entries: entries}).Build()
			if err != nil {
				return nil, nil, err
			}
			h := sha256.Sum256(b)
			return b, h[:], files.Put(h[:], b)
		}
		for _, t := range p.filters {
			filter, mode, found, err := g.FixtureFilterMode(int(t.filter), int(t.mode))
			if err != nil {
				return err
			}
			if !found {
				res.Skipped++
				continue
			}
			b, sum, err := build(gtable.KindFilter, t.entries)
			if err != nil {
				return err
			}
			if err := g.CatalogFilterTableAdd(res.Version, filter, mode, sum, int64(len(b)), int64(len(t.entries))); err != nil {
				return err
			}
			res.Tables++
		}
		for _, f := range []struct {
			kind    gtable.Kind
			name    string
			entries []gtable.Entry
		}{{gtable.KindService, "service", p.service}, {gtable.KindCategory, "category", p.cats}, {gtable.KindNoRedirect, "no_redirect", p.noRedir}} {
			if len(f.entries) == 0 {
				continue
			}
			b, sum, err := build(f.kind, f.entries)
			if err != nil {
				return err
			}
			if err := g.CatalogFileAdd(res.Version, f.name, sum, int64(len(b)), int64(len(f.entries))); err != nil {
				return err
			}
			res.Files++
		}
		for _, r := range []struct {
			kind string
			rows [][2]string
		}{{"safe_search", p.safe}, {"youtube", p.youtube}} {
			for _, row := range r.rows {
				if err := g.CatalogRewriteAdd(res.Version, r.kind, row[0], row[1]); err != nil {
					return err
				}
				res.Rewrites++
			}
		}
		if err := g.CatalogVersionBuilt(res.Version, []byte(`{}`), 0); err != nil {
			return err
		}
		_, err := g.CatalogRelease(res.Version, false)
		return err
	})
	return res, err
}
