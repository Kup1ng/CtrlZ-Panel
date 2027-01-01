package hubcatalog_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubcatalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

type fakeStore struct {
	mu  sync.Mutex
	got store.HubCatalogServed
	err error
}

func (f *fakeStore) HubCatalogServed(context.Context) (store.HubCatalogServed, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.got, f.err
}

func (f *fakeStore) set(got store.HubCatalogServed, err error) {
	f.mu.Lock()
	f.got, f.err = got, err
	f.mu.Unlock()
}

type vol struct {
	t   *testing.T
	dir string
}

func newVol(t *testing.T) vol {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, hubcatalog.TablesDir), 0o755); err != nil {
		t.Fatal(err)
	}
	return vol{t, dir}
}

// put writes a table named by the hash of name and returns the hash.
func (v vol) put(name string, data []byte) []byte {
	v.t.Helper()
	sum := sha256.Sum256([]byte(name))
	if err := os.WriteFile(filepath.Join(v.dir, hubcatalog.TablesDir, hex.EncodeToString(sum[:])), data, 0o644); err != nil {
		v.t.Fatal(err)
	}
	return sum[:]
}

func (v vol) path(h []byte) string {
	return filepath.Join(v.dir, hubcatalog.TablesDir, hex.EncodeToString(h))
}

func index(t *testing.T, v vol, st *fakeStore) *hubcatalog.Index {
	t.Helper()
	x := hubcatalog.New(hubcatalog.Config{Store: st, Dir: v.dir})
	if err := x.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	return x
}

func read(t *testing.T, f *os.File) string {
	t.Helper()
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAServedTableIsOpenedAtItsRowsSize(t *testing.T) {
	v := newVol(t)
	h := v.put("t1", []byte("table one"))
	st := &fakeStore{}
	st.set(store.HubCatalogServed{Released: 7, Files: []store.HubCatalogFile{{Hash: h, Size: 9, Version: 7}}}, nil)
	x := index(t, v, st)
	if !x.Has(h) {
		t.Fatal("a table of a served version is not served")
	}
	f, size, err := x.Open(h)
	if err != nil || size != 9 || read(t, f) != "table one" {
		t.Fatalf("open: %v size %d", err, size)
	}
}

func TestATableOfNoServedVersionIsNotOpenedWhateverTheVolumeHolds(t *testing.T) {
	v := newVol(t)
	served := v.put("served", []byte("s"))
	staged := v.put("staged", []byte("a table of a version that is not released"))
	st := &fakeStore{}
	st.set(store.HubCatalogServed{Released: 1, Files: []store.HubCatalogFile{{Hash: served, Size: 1, Version: 1}}}, nil)
	x := index(t, v, st)
	if x.Has(staged) {
		t.Fatal("a file on the volume that no served version names is served")
	}
	if _, _, err := x.Open(staged); !errors.Is(err, hubcatalog.ErrNotServed) || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("an unserved hash: %v", err)
	}
	if _, _, err := x.Open([]byte{1, 2, 3}); !errors.Is(err, hubcatalog.ErrNotServed) {
		t.Fatalf("a hash that is not 32 bytes: %v", err)
	}
	if x.Has([]byte{1}) {
		t.Fatal("a short hash is served")
	}
}

func TestATableWhoseSizeIsNotItsRowsIsNeverSent(t *testing.T) {
	v := newVol(t)
	h := v.put("t", []byte("twelve bytes"))
	st := &fakeStore{}
	st.set(store.HubCatalogServed{Released: 1, Files: []store.HubCatalogFile{{Hash: h, Size: 13, Version: 1}}}, nil)
	x := index(t, v, st)
	if _, _, err := x.Open(h); !errors.Is(err, hubcatalog.ErrFile) || errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a file of another size: %v", err)
	}
	// A file grown after the row was written is as wrong as a short one.
	if err := os.WriteFile(v.path(h), []byte("a longer body than the row says it is"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := x.Open(h); !errors.Is(err, hubcatalog.ErrFile) {
		t.Fatalf("a grown file: %v", err)
	}
}

func TestAMissingTableIsAFileErrorAndNotAnUnservedHash(t *testing.T) {
	v := newVol(t)
	sum := sha256.Sum256([]byte("never written"))
	st := &fakeStore{}
	st.set(store.HubCatalogServed{Released: 1, Files: []store.HubCatalogFile{{Hash: sum[:], Size: 5, Version: 1}}}, nil)
	x := index(t, v, st)
	// The row exists, so the node may keep asking: Unavailable at the door, never the NotFound of a hash nobody serves.
	if _, _, err := x.Open(sum[:]); !errors.Is(err, hubcatalog.ErrFile) || errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a row without a file: %v", err)
	}
}

func TestALinkOnTheVolumeIsNotFollowed(t *testing.T) {
	v := newVol(t)
	secret := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(secret, []byte("outside the tree"), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("linked"))
	if err := os.Symlink(secret, v.path(sum[:])); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	st := &fakeStore{}
	st.set(store.HubCatalogServed{Released: 1, Files: []store.HubCatalogFile{{Hash: sum[:], Size: 16, Version: 1}}}, nil)
	x := index(t, v, st)
	if f, _, err := x.Open(sum[:]); err == nil {
		t.Fatalf("a link was followed and gave %q", read(t, f))
	}
}

func TestADirectoryInPlaceOfATableIsRefused(t *testing.T) {
	v := newVol(t)
	sum := sha256.Sum256([]byte("dir"))
	if err := os.Mkdir(v.path(sum[:]), 0o755); err != nil {
		t.Fatal(err)
	}
	st := &fakeStore{}
	st.set(store.HubCatalogServed{Released: 1, Files: []store.HubCatalogFile{{Hash: sum[:], Size: 4096, Version: 1}}}, nil)
	x := index(t, v, st)
	if f, _, err := x.Open(sum[:]); err == nil {
		f.Close()
		t.Fatal("a directory was opened as a table")
	}
}

// A row that the wire validator would refuse (a size of 0 or above the cap, a hash of another length) names no file to serve.
func TestRowsTheWireWouldRefuseAreNotIndexed(t *testing.T) {
	v := newVol(t)
	zero := v.put("zero", nil)
	huge := v.put("huge", []byte("x"))
	good := v.put("good", []byte("g"))
	st := &fakeStore{}
	st.set(store.HubCatalogServed{Released: 2, Files: []store.HubCatalogFile{
		{Hash: zero, Size: 0, Version: 2}, {Hash: huge, Size: wire.MaxTableBlob + 1, Version: 2},
		{Hash: []byte{9, 9}, Size: 1, Version: 2}, {Hash: good, Size: 1, Version: 2},
	}}, nil)
	x := index(t, v, st)
	if x.Has(zero) || x.Has(huge) || !x.Has(good) {
		t.Fatalf("zero %v huge %v good %v", x.Has(zero), x.Has(huge), x.Has(good))
	}
}

func TestReleasedIsUnknownUntilARead(t *testing.T) {
	v := newVol(t)
	st := &fakeStore{}
	x := hubcatalog.New(hubcatalog.Config{Store: st, Dir: v.dir})
	if _, known := x.Released(); known {
		t.Fatal("a version is known before any read")
	}
	if x.Has(make([]byte, 32)) {
		t.Fatal("a table is served before any read")
	}
	// No version current: known, and zero. That is not "unknown": the lag alert needs the two apart.
	st.set(store.HubCatalogServed{}, nil)
	if err := x.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, known := x.Released(); !known || got != 0 {
		t.Fatalf("released %d known %v", got, known)
	}
	st.set(store.HubCatalogServed{Released: 1700000000}, nil)
	if err := x.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, known := x.Released(); !known || got != 1700000000 {
		t.Fatalf("released %d known %v", got, known)
	}
}

// A database that blinks leaves what the hub holds: a node in the middle of a 400 MB fetch must not lose its tables to one failed read.
func TestAFailedReadKeepsTheLastServedSet(t *testing.T) {
	v := newVol(t)
	h := v.put("t", []byte("t"))
	st := &fakeStore{}
	st.set(store.HubCatalogServed{Released: 3, Files: []store.HubCatalogFile{{Hash: h, Size: 1, Version: 3}}}, nil)
	x := index(t, v, st)
	st.set(store.HubCatalogServed{}, errors.New("database is down"))
	if err := x.Refresh(t.Context()); err == nil {
		t.Fatal("a failed read said nothing")
	}
	if !x.Has(h) {
		t.Fatal("a failed read dropped the served set")
	}
	if got, known := x.Released(); !known || got != 3 {
		t.Fatalf("released %d known %v after a failed read", got, known)
	}
}

// After a release the old version's files are still there for the node that was told of it (the previous and the retired, p6-catalog 6.5), and a version
// that dropped out of the rows is no longer served.
func TestAFileLeavesTheSetWhenItsVersionDoes(t *testing.T) {
	v := newVol(t)
	old := v.put("old", []byte("o"))
	cur := v.put("cur", []byte("c"))
	st := &fakeStore{}
	st.set(store.HubCatalogServed{Released: 2, Files: []store.HubCatalogFile{{Hash: old, Size: 1, Version: 1}, {Hash: cur, Size: 1, Version: 2}}}, nil)
	x := index(t, v, st)
	if !x.Has(old) || !x.Has(cur) {
		t.Fatal("both versions are served")
	}
	st.set(store.HubCatalogServed{Released: 2, Files: []store.HubCatalogFile{{Hash: cur, Size: 1, Version: 2}}}, nil)
	if err := x.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if x.Has(old) || !x.Has(cur) {
		t.Fatalf("old %v cur %v", x.Has(old), x.Has(cur))
	}
}

// A link the worker plants in place of a table is refused (OPS 6.2 item 8). The FIFO case lives with bundleroot: this package may not import syscall.
func TestALinkInPlaceOfATableIsRefused(t *testing.T) {
	v := newVol(t)
	sum := sha256.Sum256([]byte("link"))
	target := filepath.Join(v.dir, "outside")
	if err := os.WriteFile(target, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, v.path(sum[:])); err != nil {
		t.Skipf("no symlink here: %v", err)
	}
	st := &fakeStore{}
	st.set(store.HubCatalogServed{Released: 1, Files: []store.HubCatalogFile{{Hash: sum[:], Size: 1, Version: 1}}}, nil)
	x := index(t, v, st)
	f, _, err := x.Open(sum[:])
	if f != nil {
		f.Close()
	}
	if !errors.Is(err, hubcatalog.ErrFile) {
		t.Fatalf("a symlink was opened as a table: %v", err)
	}
}

// countingHandler counts the records it is given.
type countingHandler struct{ n *atomic.Int32 }

func (h countingHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h countingHandler) Handle(context.Context, slog.Record) error {
	h.n.Add(1)
	return nil
}
func (h countingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h countingHandler) WithGroup(string) slog.Handler      { return h }

// A node that asks again and again for a served table whose file is broken must not set the hub's log volume: one line per hash until the next refresh (N2-r1-5).
func TestABrokenServedTableIsLoggedOncePerRefresh(t *testing.T) {
	v := newVol(t)
	h := v.put("t", []byte("twelve bytes"))
	st := &fakeStore{}
	st.set(store.HubCatalogServed{Released: 1, Files: []store.HubCatalogFile{{Hash: h, Size: 13, Version: 1}}}, nil)
	var n atomic.Int32
	x := hubcatalog.New(hubcatalog.Config{Store: st, Dir: v.dir, Log: slog.New(countingHandler{&n})})
	if err := x.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	for range 20 {
		if _, _, err := x.Open(h); !errors.Is(err, hubcatalog.ErrFile) {
			t.Fatalf("open: %v", err)
		}
	}
	if n.Load() != 1 {
		t.Fatalf("%d log lines for 20 opens of one broken table, want 1", n.Load())
	}
	if err := x.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := x.Open(h); !errors.Is(err, hubcatalog.ErrFile) || n.Load() != 2 {
		t.Fatalf("after a refresh: %v, %d lines, want one more", err, n.Load())
	}
}
