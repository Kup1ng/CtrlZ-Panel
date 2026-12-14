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
// 3): the filter tables named by wire id (filter wire << 16 | mode wire), and, when the version has them, the service, category and
// never-proxied tables. One version for the whole job, so a release in the middle of a run changes nothing under it.
//
// The real catalogue of P6 (p6-catalog 12.2) reads `/srv/ctrlz/catalog` and keeps a version's files 24 hours after its release; it
// replaces FileCatalog when it lands, and nothing else of the job changes.
type CatalogSource interface {
	Open(ctx context.Context, cur store.CatalogVersionRow, wires []uint32) (*policy.CatalogSet, error)
}

// MaxCatalogBytes is the most table bytes one preview holds in memory at once. The worker runs under GOMEMLIMIT of 200 MiB with the
// compiler and River in the same process, and a file is read whole (Artifacts.Get, into one buffer of the file's size), so the sum of the tables a job needs is checked
// from the file sizes before the first is read: a tenant that turns on more than this is ended `too_large`, not the worker killed
// with every other tenant's SMS and compile. The catalogue of P6 maps its files and takes the bound away.
const MaxCatalogBytes = 128 << 20

// FileCatalog opens the filter tables of a version from the artifacts directory, where the files are named by the hex SHA-256 of their
// bytes (compiler.DirArtifacts). It has no service, category or never-proxied table: those belong to the catalogue of P6, so until it
// lands a name is judged by rules, geo and filters, and the TLD rule of D42 is the only never-proxied name it knows.
type FileCatalog struct {
	Artifacts *compiler.DirArtifacts
	// MaxBytes bounds the sum of the table files; zero is MaxCatalogBytes. A test sets it small.
	MaxBytes int64
}

// ErrCatalog is any refusal to open a catalog: a missing or damaged table, or a set that does not hold together. It carries no
// name, hash or path.
var ErrCatalog = errors.New("preview: catalog tables do not open")

// ErrCatalogTooLarge is a set of tables over MaxCatalogBytes; the job ends `too_large`.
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
	for _, t := range cur.Tables {
		if !want[policy.FilterWire(t.FilterWire, t.ModeWire)] {
			continue
		}
		n := c.Artifacts.Size(t.Hash)
		if n < 0 {
			return nil, fmt.Errorf("%w: table file", ErrCatalog)
		}
		if total += n; total > limit {
			return nil, ErrCatalogTooLarge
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
	// A wire a profile uses and the version has no table for is a filter the catalogue retired: the blob names it, the node would
	// report it missing, and the preview judges it as matching nothing, as the node does.
	cat, err := policy.NewCatalog(nil, filters, nil, nil, policy.Rewrite{})
	if err != nil {
		return nil, fmt.Errorf("%w: set", ErrCatalog)
	}
	return policy.NewCatalogSet(cat)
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
