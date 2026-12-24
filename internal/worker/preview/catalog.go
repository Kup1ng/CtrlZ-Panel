package preview

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"

	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/noredirect"
	"github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Panel/internal/compiler"
	"github.com/Kup1ng/CtrlZ-Panel/internal/mmapfile"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// CatalogSource opens the global tables a preview judges names against, of the catalog version it pinned at its start (9.2 step 1,
// 3): the filter tables named by wire id (filter wire << 16 | mode wire), and, when the version has them, the service and never-proxied
// tables. The category table is left out on purpose: it only classifies traffic for the statistics and decides no action, and it is the
// largest file of a version. One version for the whole job, so a release in the middle of a run changes nothing under it.
//
// The files are the tree of the importer (p6-catalog 3.3, `/srv/ctrlz/catalog/tables`), where a version's tables stay for 24 hours after its
// release, so a job that pinned a version before a release still finds them.
//
// The tables may be mappings of those files, so the set is good until release is called and not a moment after: the caller calls
// release once, on every path, after its last read, and keeps no table of the set. An error comes with no set and no release.
type CatalogSource interface {
	Open(ctx context.Context, cur store.CatalogVersionRow, wires []uint32) (set *policy.CatalogSet, release func(), err error)
}

// MaxCatalogBytes is the most table bytes one preview maps at once, each file counted once.
//
// The tables are mapped (internal/mmapfile), so they are not on the Go heap and GOMEMLIMIT does not count them. Their pages are the
// files' page cache: charged to a container that touched them, shared with every other reader, clean, and dropped by the kernel under
// memory pressure instead of ending the worker. Every page is read once, by the hash check and the table's own validation, and read
// again from disk if it was dropped. What the bound is for is a damaged or runaway version, which must not map without limit nor keep
// the one preview worker busy until its timeout.
//
// It holds every choice a person can make. A preview opens the tables that any profile of the tenant has on and the target's, so the
// most it can open is every mode of every filter beside the service and never-proxied tables: about 220 MB and 1.5 MB on the
// catalogue of the fourth real data run (docs/realdata-2026-12-24), and about 205 MB of filter tables at the size of D31. The bound
// is more than twice that. Several tenants do not multiply it: previews run one at a time (batchjobs.PreviewQueue), and two mappings
// of a file share its pages.
const MaxCatalogBytes = 512 << 20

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
//
// A file that two rows name (two modes with the same list have the same bytes) is opened, counted and checked once.
func (c FileCatalog) Open(ctx context.Context, cur store.CatalogVersionRow, wires []uint32) (*policy.CatalogSet, func(), error) {
	if c.Artifacts == nil {
		return nil, nil, ErrCatalog
	}
	limit := c.MaxBytes
	if limit <= 0 {
		limit = MaxCatalogBytes
	}
	held := &heldTables{arts: c.Artifacts, version: cur.Version, limit: limit, files: map[string]*heldTable{}}
	// The descriptors are closed on every path, since a mapping holds its file by itself. The mappings are ended here on every path
	// that does not hand them to the caller, a panic included.
	handedOver := false
	defer func() {
		held.closeFiles()
		if !handedOver {
			held.unmap()
		}
	}()
	set, err := held.open(ctx, cur, wires)
	if err != nil {
		return nil, nil, err
	}
	handedOver = true
	return set, held.unmap, nil
}

// heldTables are the files one Open holds: their descriptors until it returns, and their mappings until the set is released.
type heldTables struct {
	arts    *compiler.DirArtifacts
	version uint64
	limit   int64
	total   int64
	files   map[string]*heldTable // by hash
	unmaps  []func() error
}

type heldTable struct {
	f     *os.File
	size  int64
	table *gtable.Table // nil until the file is mapped and checked
}

// open builds the set of the wires wanted over the files of the version.
func (h *heldTables) open(ctx context.Context, cur store.CatalogVersionRow, wires []uint32) (*policy.CatalogSet, error) {
	want := make(map[uint32]bool, len(wires))
	for _, w := range wires {
		want[w] = true
	}
	// Every file is opened, and its size taken from the open descriptor, before any is mapped: what is judged against the bound is
	// what gets mapped.
	for _, t := range cur.Tables {
		if !want[policy.FilterWire(t.FilterWire, t.ModeWire)] {
			continue
		}
		if err := h.add(t.Hash); err != nil {
			return nil, err
		}
	}
	// The files that decide an action: the service table (a Block Service rule) and the never-proxied list (a Redirect that acts as
	// Bypass, D42). A name of another kind of file is not read.
	var wantFiles []store.CatalogFile
	for _, f := range cur.Files {
		if _, ok := fileTableKind(f.Kind); ok {
			if err := h.add(f.Hash); err != nil {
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
		tab, err := h.table(ctx, t.Hash, gtable.KindFilter)
		if err != nil {
			return nil, err
		}
		filters[w] = tab
	}
	var services, noRedirect *gtable.Table
	for _, f := range wantFiles {
		wantKind, _ := fileTableKind(f.Kind)
		tab, err := h.table(ctx, f.Hash, wantKind)
		if err != nil {
			return nil, err
		}
		if wantKind == gtable.KindService {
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
	set, err := policy.NewCatalogSet(cat)
	if err != nil {
		return nil, fmt.Errorf("%w: set", ErrCatalog)
	}
	return set, nil
}

// add opens the file of a hash and counts its size against the bound.
func (h *heldTables) add(hash []byte) error {
	if _, ok := h.files[string(hash)]; ok {
		return nil
	}
	f, size, err := h.arts.Open(hash)
	if err != nil {
		return fmt.Errorf("%w: table file", ErrCatalog)
	}
	h.files[string(hash)] = &heldTable{f: f, size: size}
	if h.total += size; h.total > h.limit {
		return ErrCatalogTooLarge
	}
	return nil
}

// table maps the file of a hash that add opened, the first time it is asked for, and returns the table over the mapping. The bytes
// are checked against the hash the version names before anything reads them as a table. Once for each file and job is enough: a
// published file is never written in place (a new one arrives by rename, an old one leaves by unlink), so the pages that were
// checked stay the pages of the file.
func (h *heldTables) table(ctx context.Context, hash []byte, kind gtable.Kind) (*gtable.Table, error) {
	held := h.files[string(hash)]
	if held == nil {
		return nil, fmt.Errorf("%w: table file", ErrCatalog)
	}
	if held.table == nil {
		// Hashing and validating read the whole file, so a job that is over stops between files.
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		data, unmap, err := mmapfile.Map(held.f, held.size)
		if err != nil {
			return nil, fmt.Errorf("%w: table file", ErrCatalog)
		}
		h.unmaps = append(h.unmaps, unmap)
		if sum := sha256.Sum256(data); !bytes.Equal(sum[:], hash) {
			return nil, fmt.Errorf("%w: table file", ErrCatalog)
		}
		tab, err := gtable.Open(data)
		if err != nil || tab.CatalogVersion() != h.version {
			return nil, fmt.Errorf("%w: table", ErrCatalog)
		}
		held.table = tab
	}
	if held.table.Kind() != kind {
		return nil, fmt.Errorf("%w: table", ErrCatalog)
	}
	return held.table, nil
}

func (h *heldTables) closeFiles() {
	for _, t := range h.files {
		_ = t.f.Close()
	}
}

// unmap ends every mapping; a second call finds none. An unmap of a mapping this process made cannot fail in a way a caller could
// act on.
func (h *heldTables) unmap() {
	for _, u := range h.unmaps {
		_ = u()
	}
	h.unmaps = nil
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
