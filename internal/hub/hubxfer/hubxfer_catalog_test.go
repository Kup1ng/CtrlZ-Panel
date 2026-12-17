package hubxfer_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubxfer"
)

// tables is a hubxfer.Catalog over a directory: a hash is served when it was put, and open answers what the test set for it.
type tables struct {
	dir    string
	served map[string]bool
	err    map[string]error
}

func newTables(t *testing.T) *tables {
	return &tables{dir: t.TempDir(), served: map[string]bool{}, err: map[string]error{}}
}

func (c *tables) put(t *testing.T, name string, data []byte) []byte {
	t.Helper()
	sum := sha256.Sum256([]byte(name))
	if err := os.WriteFile(filepath.Join(c.dir, hex.EncodeToString(sum[:])), data, 0o600); err != nil {
		t.Fatal(err)
	}
	c.served[string(sum[:])] = true
	return sum[:]
}

func (c *tables) Has(h []byte) bool { return c.served[string(h)] }

func (c *tables) Open(h []byte) (*os.File, int64, error) {
	if err := c.err[string(h)]; err != nil {
		return nil, 0, err
	}
	f, err := os.Open(filepath.Join(c.dir, hex.EncodeToString(h)))
	if err != nil {
		return nil, 0, err
	}
	st, _ := f.Stat()
	return f, st.Size(), nil
}

func fetch(t *testing.T, w *world, h []byte, off uint64) (*stream[hubv1.BlobChunk], error) {
	t.Helper()
	st := &stream[hubv1.BlobChunk]{ctx: ctxOf(w.a)}
	return st, w.svc.FetchBlob(&hubv1.FetchBlobRequest{Hash: h, Offset: off}, st)
}

func join(st *stream[hubv1.BlobChunk]) []byte {
	var b []byte
	for _, c := range st.sent {
		b = append(b, c.Data...)
	}
	return b
}

// p6-catalog 11.2: FetchBlob serves the tables of the catalogue by hash. They are not the artifacts' files, they can be far above the blob cap, and the
// hub checks their size (the Catalog's job) and not their bytes (the node's).
func TestFetchBlobServesACatalogueTableAboveTheBlobCap(t *testing.T) {
	w := newWorld(t)
	c := newTables(t)
	w.svc = hubxfer.New(hubxfer.Service{Log: w.log, Bounds: w.bounds, Files: w.files, Catalog: c, Wanted: w.wants})

	// A sparse file one byte above the profile blob cap: the artifacts door refuses such a file (TestBlobIsCheckedAndBoundedAndNeverReadWhole), this one
	// must not. The fetch resumes 100 bytes before the end, so one chunk goes out and no pacing is waited for.
	h := c.put(t, "big", nil)
	fl, err := os.OpenFile(filepath.Join(c.dir, hex.EncodeToString(h)), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	size := int64(hubxfer.MaxBlobBytes + 1)
	if err := fl.Truncate(size); err != nil {
		fl.Close()
		t.Skipf("no sparse file here: %v", err)
	}
	if _, err := fl.WriteAt(bytes.Repeat([]byte("t"), 100), size-100); err != nil {
		t.Fatal(err)
	}
	fl.Close()
	st, err := fetch(t, w, h, uint64(size-100))
	if err != nil {
		t.Fatal(err)
	}
	if len(st.sent) != 1 || !st.sent[0].Last || !bytes.Equal(join(st), bytes.Repeat([]byte("t"), 100)) {
		t.Fatalf("the tail of a table above the blob cap: %d chunks, %d bytes", len(st.sent), len(join(st)))
	}
	// Past the end is refused as for any blob.
	if _, err := fetch(t, w, h, uint64(size)+1); status.Code(err) != codes.OutOfRange {
		t.Fatalf("offset past the end: %v", err)
	}
}

func TestFetchBlobOfATableResumesInChunks(t *testing.T) {
	w := newWorld(t)
	c := newTables(t)
	w.svc = hubxfer.New(hubxfer.Service{Log: w.log, Bounds: w.bounds, Files: w.files, Catalog: c})
	data := bytes.Repeat([]byte("k"), hubxfer.ChunkBytes+100)
	h := c.put(t, "t1", data)
	st, err := fetch(t, w, h, 0)
	if err != nil || len(st.sent) != 2 || st.sent[0].Last || !st.sent[1].Last || !bytes.Equal(join(st), data) {
		t.Fatalf("a whole table: %v, %d chunks", err, len(st.sent))
	}
	st, err = fetch(t, w, h, hubxfer.ChunkBytes)
	if err != nil || len(st.sent) != 1 || len(st.sent[0].Data) != 100 || st.sent[0].Offset != hubxfer.ChunkBytes {
		t.Fatalf("the resume: %v", err)
	}
}

// The hub does not hash a table: 512 MiB of silence before the first byte would end the node's call at its 30 s watchdog. A file whose bytes are not
// its name is sent as it is, and the node sets it aside (p6-catalog 11.3).
func TestFetchBlobOfATableIsNotHashed(t *testing.T) {
	w := newWorld(t)
	c := newTables(t)
	w.svc = hubxfer.New(hubxfer.Service{Log: w.log, Bounds: w.bounds, Files: w.files, Catalog: c})
	h := c.put(t, "named", []byte("bytes that are not the hash of the name"))
	st, err := fetch(t, w, h, 0)
	if err != nil || string(join(st)) != "bytes that are not the hash of the name" {
		t.Fatalf("a table is sent as the volume holds it: %v", err)
	}
}

// A hash the catalogue does not serve is the artifacts door's, as it was before P6: a profile blob still comes from Files, an unknown hash is NotFound,
// and the table that is served is not asked of Files.
func TestFetchBlobKeepsTheProfileBlobDoorBesideTheCatalogue(t *testing.T) {
	w := newWorld(t)
	c := newTables(t)
	w.svc = hubxfer.New(hubxfer.Service{Log: w.log, Bounds: w.bounds, Files: w.files, Catalog: c})
	blob := []byte("a profile blob")
	sum := sha256.Sum256(blob)
	w.files.put(t, hex.EncodeToString(sum[:]), blob)
	st, err := fetch(t, w, sum[:], 0)
	if err != nil || string(join(st)) != "a profile blob" {
		t.Fatalf("a profile blob beside a catalogue: %v", err)
	}
	if _, err := fetch(t, w, make([]byte, 32), 0); status.Code(err) != codes.NotFound {
		t.Fatalf("an unknown hash: %v", err)
	}
	// A file that is on the catalogue volume and in no served version is not a table the hub sends: Has is the gate.
	other := sha256.Sum256([]byte("unserved"))
	if err := os.WriteFile(filepath.Join(c.dir, hex.EncodeToString(other[:])), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, err := fetch(t, w, other[:], 0); status.Code(err) != codes.NotFound || len(st.sent) != 0 {
		t.Fatalf("a file nobody serves: %v, %d chunks", err, len(st.sent))
	}
}

// A table that stopped being served between Has and Open is NotFound; one that is served and cannot be opened now (a missing file, another size) is
// Unavailable, which a node retries with its backoff.
func TestFetchBlobOfATableNamesTheKindOfFailure(t *testing.T) {
	w := newWorld(t)
	c := newTables(t)
	w.svc = hubxfer.New(hubxfer.Service{Log: w.log, Bounds: w.bounds, Files: w.files, Catalog: c})
	gone := c.put(t, "gone", []byte("x"))
	c.err[string(gone)] = &fs.PathError{Op: "open", Path: "x", Err: fs.ErrNotExist}
	if _, err := fetch(t, w, gone, 0); status.Code(err) != codes.NotFound {
		t.Fatalf("a table that is no longer served: %v", err)
	}
	broken := c.put(t, "broken", []byte("x"))
	c.err[string(broken)] = errors.New("the file is not what its row says")
	st, err := fetch(t, w, broken, 0)
	if status.Code(err) != codes.Unavailable || len(st.sent) != 0 {
		t.Fatalf("a table that cannot be sent now: %v", err)
	}
}

// A call with no node identity is refused before the catalogue is looked at, as every transfer door is.
func TestFetchBlobOfATableNeedsANodeIdentity(t *testing.T) {
	w := newWorld(t)
	c := newTables(t)
	w.svc = hubxfer.New(hubxfer.Service{Log: w.log, Bounds: w.bounds, Files: w.files, Catalog: c})
	h := c.put(t, "t", []byte("x"))
	st := &stream[hubv1.BlobChunk]{ctx: t.Context()}
	if err := w.svc.FetchBlob(&hubv1.FetchBlobRequest{Hash: h}, st); status.Code(err) != codes.Unauthenticated || len(st.sent) != 0 {
		t.Fatalf("no identity: %v", err)
	}
}

// lineCounter is a slog handler that only counts the records it gets.
type lineCounter struct{ n *atomic.Int64 }

func (h lineCounter) Enabled(context.Context, slog.Level) bool  { return true }
func (h lineCounter) Handle(context.Context, slog.Record) error { h.n.Add(1); return nil }
func (h lineCounter) WithAttrs([]slog.Attr) slog.Handler        { return h }
func (h lineCounter) WithGroup(string) slog.Handler             { return h }

// A node sets the rate of its own FetchBlob calls, so a broken served table must not write a line per call: the Catalog logs it once per refresh (N2-r1-5).
// A profile blob that fails its hash is the opposite: this door is the operator's only sign of a damaged artifacts volume, so every call logs (N2-r2-1, r2-3).
func TestFetchBlobLogsABrokenBlobButNotABrokenTable(t *testing.T) {
	w := newWorld(t)
	c := newTables(t)
	var n atomic.Int64
	w.svc = hubxfer.New(hubxfer.Service{Log: w.log, Bounds: w.bounds, Files: w.files, Catalog: c, Logger: slog.New(lineCounter{&n})})
	broken := c.put(t, "broken", []byte("x"))
	c.err[string(broken)] = errors.New("the file is not what its row says")
	const calls = 5
	for range calls {
		if _, err := fetch(t, w, broken, 0); status.Code(err) != codes.Unavailable {
			t.Fatalf("a broken served table: %v", err)
		}
	}
	if got := n.Load(); got != 0 {
		t.Fatalf("a broken served table wrote %d lines for %d calls; the Catalog logs it once per refresh", got, calls)
	}
	sum := sha256.Sum256([]byte("what the name says"))
	w.files.put(t, hex.EncodeToString(sum[:]), []byte("what the volume holds"))
	for range calls {
		if _, err := fetch(t, w, sum[:], 0); status.Code(err) != codes.Unavailable {
			t.Fatalf("a profile blob that fails its hash: %v", err)
		}
	}
	if got := n.Load(); got != calls {
		t.Fatalf("a damaged profile blob wrote %d lines for %d calls; each must be logged", got, calls)
	}
}
