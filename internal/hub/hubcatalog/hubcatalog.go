// Package hubcatalog is the hub's side of the catalogue's delivery (p6-catalog 11.2): it knows which table files a node may ask for, opens them from the
// volume the worker writes, and says which version is released.
//
// The files are the worker's word, not the hub's. The worker parses hostile data and writes /srv/ctrlz/catalog, so every file is opened through one os.Root
// (bundleroot): no link, no FIFO, regular by fstat (3.3). The name is built from the 64 hex digits of a 32-byte hash that a database row gave, never from
// anything a node sent, and a hash that is in no row of a served version is not a file this package opens at all.
//
// The hub checks the size and not the bytes. The node hashes what it fetches (p6-catalog 11.3) and sets a table that does not match aside, and a table can be
// 512 MiB: hashing one before the first byte, paid at the node's 8 MiB/s, would be a minute of silence and the node's transfer watchdog (30 s) would end the
// call. The size is what 3.3 asks of the hub.
//
// Which versions are served is read from the database every Every, into memory, so that a FetchBlob of a node costs no connection (the transfer pool is for
// the log, p4-nodes 5.7). A hash that a release added is therefore asked for at most Every too early; the node asks again with its own backoff.
package hubcatalog

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/bundleroot"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Every is the time between two reads of the served versions. The release makes a version current and the compiler's entry follows within a second or
// two and then waits for the canary, so a read of 5 s is behind no node that is told about the version.
const Every = 5 * time.Second

// readTimeout bounds one read of the database.
const readTimeout = 10 * time.Second

// TablesDir is the directory of the volume that holds the tables, named by their hash (3.3).
const TablesDir = "tables"

// ErrNotServed says the hash is in no row of a served version. What Open returns wraps it together with fs.ErrNotExist, so a caller that treats "no such
// file" alike gets it too. It is a plain sentinel because the lint of package-level state allows nothing but errors.New.
var ErrNotServed = errors.New("hubcatalog: not a served table")

func notServed() error { return fmt.Errorf("%w: %w", ErrNotServed, fs.ErrNotExist) }

// ErrFile says a served table's file cannot be sent: it is missing, is not a regular file, or its size is not its row's. The node asks again, and the
// worker's own check (catalog_build_failed, 3.3) is what raises the alert for it.
var ErrFile = errors.New("hubcatalog: the table file is not what its row says")

// Store is what the index reads. *store.Store has it.
type Store interface {
	HubCatalogServed(ctx context.Context) (store.HubCatalogServed, error)
}

// Config is what an Index is built from.
type Config struct {
	Store Store
	// Dir is the mount point of /srv/ctrlz/catalog.
	Dir string
	Log *slog.Logger
}

type snapshot struct {
	released uint64
	files    map[[32]byte]int64 // hash -> the size of its row
	// warned holds the hashes whose broken file was already logged in this snapshot: a node that asks for one over and over must not set the log volume.
	warned sync.Map
}

// Index is the set of served files and the released version.
type Index struct {
	st   Store
	tree *bundleroot.Tree
	log  *slog.Logger
	cur  atomic.Pointer[snapshot]
}

// New makes an Index that has read nothing: it serves nothing and knows no version until Refresh has succeeded once.
func New(cfg Config) *Index {
	return &Index{st: cfg.Store, tree: bundleroot.New(cfg.Dir), log: cfg.Log}
}

// Refresh reads the served versions once. A failed read leaves what is held, so a database that blinks stops no node's fetch.
func (x *Index) Refresh(ctx context.Context) error {
	rctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	got, err := x.st.HubCatalogServed(rctx)
	if err != nil {
		return err
	}
	s := &snapshot{files: make(map[[32]byte]int64, len(got.Files))}
	if got.Released > 0 {
		s.released = uint64(got.Released)
	}
	for _, f := range got.Files {
		// A row the validator of the wire would refuse is no file to serve: the node would refuse the reference that names it.
		if len(f.Hash) != 32 || f.Size < 1 || f.Size > wire.MaxTableBlob {
			continue
		}
		s.files[[32]byte(f.Hash)] = f.Size
	}
	x.cur.Store(s)
	return nil
}

// Released is the number of the current version, and known is false until a read has succeeded. A read that found no current version says 0 and known.
func (x *Index) Released() (version uint64, known bool) {
	s := x.cur.Load()
	if s == nil {
		return 0, false
	}
	return s.released, true
}

// Has says whether hash is a table of a served version.
func (x *Index) Has(hash []byte) bool {
	s := x.cur.Load()
	if s == nil || len(hash) != 32 {
		return false
	}
	_, ok := s.files[[32]byte(hash)]
	return ok
}

// Open opens the file of a served table. The size is the row's: a file of another size is ErrFile and is never sent. The caller closes the file.
func (x *Index) Open(hash []byte) (*os.File, int64, error) {
	s := x.cur.Load()
	if s == nil || len(hash) != 32 {
		return nil, 0, notServed()
	}
	want, ok := s.files[[32]byte(hash)]
	if !ok {
		return nil, 0, notServed()
	}
	f, st, err := x.tree.OpenFile(TablesDir + "/" + hex.EncodeToString(hash))
	if err != nil {
		if s.first(hash) && x.log != nil {
			x.log.Warn("a served catalogue table cannot be opened")
		}
		return nil, 0, ErrFile
	}
	if st.Size() != want {
		f.Close()
		if s.first(hash) && x.log != nil {
			x.log.Warn("a served catalogue table has another size than its row")
		}
		return nil, 0, ErrFile
	}
	return f, want, nil
}

// first says whether this is the first fault of the hash in this snapshot, so the caller logs once per snapshot: the line is a sign for the operator
// and not a counter of a node's requests. The message stays at the call, a constant, as the closed-values lint wants.
func (s *snapshot) first(hash []byte) bool {
	_, seen := s.warned.LoadOrStore([32]byte(hash), struct{}{})
	return !seen
}

type unit string

const unitRefresh unit = "hub_catalog"

func (u unit) Valid() bool { return u == unitRefresh }

// Run reads at once and then every Every until ctx ends.
func (x *Index) Run(ctx context.Context) {
	t := time.NewTicker(Every)
	defer t.Stop()
	for {
		func() {
			defer safego.Keep(x.log, unitRefresh)
			if err := x.Refresh(ctx); err != nil && x.log != nil {
				x.log.Warn("the served catalogue versions could not be read")
			}
		}()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
