package preview

import (
	"context"
	"errors"
	"fmt"

	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/noredirect"
	"github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Panel/internal/compiler"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// CatalogSource opens the global tables a preview judges names against, of the catalog version it pinned at its start (9.2 step 1,
// 3): the filter tables named by wire id (filter wire << 16 | mode wire), and, when the version has them, the service and never-proxied
// tables. The category table is left out on purpose: it only classifies traffic for the statistics and decides no action, and it is the
// largest file of a version. One version for the whole job, so a release in the middle of a run changes nothing under it.
//
// The files are the tree of the importer (p6-catalog 3.3, `/srv/ctrlz/catalog/tables`), where a version's tables stay for 24 hours after its
// release, so a job that pinned a version before a release still finds them.
type CatalogSource interface {
	Open(ctx context.Context, cur store.CatalogVersionRow, wires []uint32) (*policy.CatalogSet, error)
}

// MaxCatalogBytes is the most table bytes one preview holds in memory at once. The worker runs under GOMEMLIMIT of 200 MiB with the
// compiler and River in the same process, and a file is read whole (Artifacts.Get, into one buffer of the file's size), so the sum of the tables a job needs is checked
// from the file sizes before the first is read: a tenant that turns on more than this is ended `catalog_too_large`, not the worker
// killed with every other tenant's SMS and compile. The service and never-proxied tables count against it like a filter table.
// New Domains in its last month mode is by itself most of the bound, so a profile with it and a few other filters is over it.
const MaxCatalogBytes = 128 << 20

// FileCatalog opens the tables of a version from a directory of files named by the hex SHA-256 of their bytes (compiler.DirArtifacts):
// in production the `tables` directory of the catalogue tree, which the importer writes, the lab's fixture loader writes too, and the
// hub reads. A version with no service or never-proxied file (a fixture without them) is judged by rules, geo and filters, and the TLD
// rule of D42 is then the only never-proxied name it knows.
type FileCatalog struct {
	Artifacts *compiler.DirArtifacts
	// MaxBytes bounds the sum of the table files; zero is MaxCatalogBytes. A test sets it small.
	MaxBytes int64
}

// ErrCatalog is any refusal to open a catalog: a missing or damaged table, or a set that does not hold together. It carries no
// name, hash or path.
var ErrCatalog = errors.New("preview: catalog tables do not open")

// ErrCatalogTooLarge is a set of tables over MaxCatalogBytes; the job ends `catalog_too_large`.
var ErrCatalogTooLarge = errors.New("preview: catalog tables are over the memory bound")

// Open implements CatalogSource. A table the version names that has no file is an error, and so is one that does not open or
// does not belong to the version: a preview over half a catalogue would show filters as doing nothing.
func (c FileCatalog) Open(_ context.Context, cur store.CatalogVersionRow, wires []uint32) (*policy.CatalogSet, error) {
	if c.Artifacts == nil {
		return nil, ErrCatalog
	}
	want := make(map[uint32]bool, len(wires))
	for _, w := range wires {
		want[w] = true
	}
	// The sizes first, before any byte is read.
	limit := c.MaxBytes
	if limit <= 0 {
		limit = MaxCatalogBytes
	}
	var total int64
	count := func(hash []byte) error {
		n := c.Artifacts.Size(hash)
		if n < 0 {
			return fmt.Errorf("%w: table file", ErrCatalog)
		}
		if total += n; total > limit {
			return ErrCatalogTooLarge
		}
		return nil
	}
	for _, t := range cur.Tables {
		if !want[policy.FilterWire(t.FilterWire, t.ModeWire)] {
			continue
		}
		if err := count(t.Hash); err != nil {
			return nil, err
		}
	}
	// The files that decide an action: the service table (a Block Service rule) and the never-proxied list (a Redirect that acts as
	// Bypass, D42). A name of another kind of file is not read.
	var wantFiles []store.CatalogFile
	for _, f := range cur.Files {
		if _, ok := fileTableKind(f.Kind); ok {
			if err := count(f.Hash); err != nil {
				return nil, err
			}
			wantFiles = append(wantFiles, f)
		}
	}
	filters := map[uint32]*gtable.Table{}
	for _, t := range cur.Tables {
		w := policy.FilterWire(t.FilterWire, t.ModeWire)
		if !want[w] {
			continue
		}
		data, err := c.Artifacts.Get(t.Hash)
		if err != nil {
			return nil, fmt.Errorf("%w: table file", ErrCatalog)
		}
		tab, err := gtable.Open(data)
		if err != nil || tab.Kind() != gtable.KindFilter || tab.CatalogVersion() != cur.Version {
			return nil, fmt.Errorf("%w: table", ErrCatalog)
		}
		filters[w] = tab
		delete(want, w)
	}
	var services, noRedirect *gtable.Table
	for _, f := range wantFiles {
		wantKind, _ := fileTableKind(f.Kind)
		data, err := c.Artifacts.Get(f.Hash)
		if err != nil {
			return nil, fmt.Errorf("%w: table file", ErrCatalog)
		}
		tab, err := gtable.Open(data)
		if err != nil || tab.Kind() != wantKind || tab.CatalogVersion() != cur.Version {
			return nil, fmt.Errorf("%w: table", ErrCatalog)
		}
		if tab.Kind() == gtable.KindService {
			services = tab
		} else {
			noRedirect = tab
		}
	}
	// A wire a profile uses and the version has no table for is a filter the catalogue retired: the blob names it, the node would
	// report it missing, and the preview judges it as matching nothing, as the node does.
	cat, err := policy.NewCatalog(services, filters, nil, noRedirect, policy.Rewrite{})
	if err != nil {
		return nil, fmt.Errorf("%w: set", ErrCatalog)
	}
	return policy.NewCatalogSet(cat)
}

// fileTableKind maps the kind of a catalog_file row to the table kind the preview opens it as. The category file is not here. It is a
// function and not a package-level map so that the package holds no mutable state (the lint of package-level state).
func fileTableKind(kind string) (gtable.Kind, bool) {
	switch kind {
	case "service":
		return gtable.KindService, true
	case "no_redirect":
		return gtable.KindNoRedirect, true
	}
	return 0, false
}

// neverProxied is the predicate of D42 for the preview's environment: the set's own list when it has one, and the built-in `.ir` and
// `.ایران` rule alone when it has none (a set with no list would otherwise answer true for every name and turn every Redirect into a
// Bypass, which a preview of a Redirect must not).
func neverProxied(set *policy.CatalogSet) func(names.Name) bool {
	if set != nil && set.NoRedirect != nil {
		return set.NeverProxied
	}
	return func(n names.Name) bool { return noredirect.NameIn(n, noredirect.Entries{}) }
}
