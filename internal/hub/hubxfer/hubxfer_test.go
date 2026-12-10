package hubxfer_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubnet"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubsign"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubxfer"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

type fakeLog struct {
	rows  []store.LogRow
	snaps []store.SnapshotRow
	reads atomic.Int64 // calls of HubLogEntries
}

func (f *fakeLog) HubLogHash(_ context.Context, seq uint64) ([]byte, bool, error) {
	for _, r := range f.rows {
		if r.Seq == seq {
			return r.EntryHash, true, nil
		}
	}
	return nil, false, nil
}

func (f *fakeLog) HubLogEntries(_ context.Context, after, upTo uint64, limit, _ int) ([]store.LogRow, error) {
	f.reads.Add(1)
	var out []store.LogRow
	for _, r := range f.rows {
		if r.Seq > after && r.Seq <= upTo && len(out) < limit {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeLog) HubSnapshots(context.Context, int) ([]store.SnapshotRow, error) {
	return f.snaps, nil
}

type bounds map[uuid.UUID]uint64

func (b bounds) Bound(id uuid.UUID) (uint64, bool) { v, ok := b[id]; return v, ok }

// files is a directory of files named by the hex of their hash, as the artifacts volume is.
type files struct{ dir string }

func (f files) put(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.dir, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f files) Open(h []byte) (*os.File, int64, error) {
	fl, err := os.Open(filepath.Join(f.dir, hex.EncodeToString(h)))
	if err != nil {
		return nil, 0, err
	}
	st, _ := fl.Stat()
	return fl, st.Size(), nil
}

type bundles struct{ dir string }

// busyErr is the error of a version whose manifest cannot be checked right now (no free place): the error carries Busy() as hubinstall's does.
type busyErr struct{}

func (busyErr) Error() string { return "busy" }
func (busyErr) Busy() bool    { return true }

// wants is what the gate says each node may fetch; a node that is not in it has nothing. err is what the read of it fails with.
type wants struct {
	mu  sync.Mutex
	m   map[uuid.UUID][]store.HubWanted
	err error
}

func (w *wants) HubWantedBundles(_ context.Context, n uuid.UUID) ([]store.HubWanted, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.m[n], w.err
}

func (w *wants) set(n uuid.UUID, in ...store.HubWanted) {
	w.mu.Lock()
	w.m[n] = in
	w.mu.Unlock()
}

func (b bundles) OpenBundleFile(k signv1.Kind, v uint64, p string) (*os.File, int64, error) {
	if k != signv1.Kind_KIND_NODE && k != signv1.Kind_KIND_GEOIP {
		return nil, 0, os.ErrNotExist
	}
	if v == 77 {
		return nil, 0, fmt.Errorf("wrapped: %w", busyErr{})
	}
	if v != 3 || p != "bin/x" {
		return nil, 0, os.ErrNotExist
	}
	f, err := os.Open(filepath.Join(b.dir, "x"))
	if err != nil {
		return nil, 0, err
	}
	st, _ := f.Stat()
	return f, st.Size(), nil
}

// stream is a server stream that records what is sent.
type stream[T any] struct {
	grpc.ServerStream
	ctx  context.Context
	mu   sync.Mutex
	sent []*T
}

func (s *stream[T]) Context() context.Context     { return s.ctx }
func (s *stream[T]) SetHeader(metadata.MD) error  { return nil }
func (s *stream[T]) SendHeader(metadata.MD) error { return nil }
func (s *stream[T]) SetTrailer(metadata.MD)       {}
func (s *stream[T]) SendMsg(any) error            { return nil }
func (s *stream[T]) RecvMsg(any) error            { return nil }
func (s *stream[T]) Send(m *T) error {
	s.mu.Lock()
	s.sent = append(s.sent, m)
	s.mu.Unlock()
	return nil
}
func ctxOf(n uuid.UUID) context.Context {
	return hubnet.WithIdentity(context.Background(), hubnet.Identity{Node: true, NodeID: n})
}

func entry(seq uint64) store.LogRow {
	h := sha256.Sum256([]byte{byte(seq)})
	return store.LogRow{Seq: seq, Class: "policy", EntryHash: h[:], Payload: []byte{byte(seq), 1, 2}}
}

type world struct {
	svc    *hubxfer.Service
	log    *fakeLog
	bounds bounds
	files  files
	pub    ed25519.PublicKey
	a, b   uuid.UUID
	wants  *wants
}

func newWorld(t *testing.T) *world {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x"), bytes.Repeat([]byte("z"), hubxfer.ChunkBytes+5), 0o600); err != nil {
		t.Fatal(err)
	}
	w := &world{log: &fakeLog{}, bounds: bounds{}, files: files{t.TempDir()}, pub: pub, a: uuid.New(), b: uuid.New(), wants: &wants{m: map[uuid.UUID][]store.HubWanted{}}}
	for i := uint64(1); i <= 5; i++ {
		w.log.rows = append(w.log.rows, entry(i))
	}
	w.svc = hubxfer.New(hubxfer.Service{Log: w.log, Bounds: w.bounds, Files: w.files, Bundles: bundles{dir}, Wanted: w.wants, Signer: hubsign.New(priv), Now: time.Now})
	return w
}

// Two nodes on one log, with different bounds: each is told, signed and sent the log up to its own bound and not a
// seq beyond it, by every door that reads the log (GetHead, FetchEntries, GetSnapshot).
func TestEveryDoorStopsAtTheNodesOwnBound(t *testing.T) {
	w := newWorld(t)
	w.bounds[w.a], w.bounds[w.b] = 2, 5
	snapBytes := []byte("snapshot-4")
	sum := sha256.Sum256(snapBytes)
	w.files.put(t, hex.EncodeToString(sum[:]), snapBytes)
	w.log.snaps = []store.SnapshotRow{{Seq: 4, StoreRef: hex.EncodeToString(sum[:])}}

	headSeq := func(n uuid.UUID) uint64 {
		env, err := w.svc.GetHead(ctxOf(n), &hubv1.GetHeadRequest{})
		if err != nil {
			t.Fatal(err)
		}
		root := &signv1.Root{Version: 1, ExpiresAt: 1 << 40, Threshold: 1,
			Keys:  []*signv1.PublicKey{{KeyId: manifest.KeyID(w.pub), Ed25519: w.pub}},
			Roles: []*signv1.RoleGrant{{Role: signv1.Role_ROLE_POLICY, KeyIds: [][]byte{manifest.KeyID(w.pub)}, Threshold: 1, ExpiresAt: 1 << 40}}}
		p, err := manifest.Verify(env, root, signv1.Role_ROLE_POLICY, manifest.TypeHead, time.Now().Unix())
		if err != nil {
			t.Fatalf("head does not verify: %v", err)
		}
		var h signv1.SignedHead
		_ = proto.Unmarshal(p, &h)
		if !bytes.Equal(h.EntryHash, w.log.rows[h.Seq-1].EntryHash) {
			t.Fatalf("head hash is not the entry's")
		}
		return h.Seq
	}
	if headSeq(w.a) != 2 || headSeq(w.b) != 5 {
		t.Fatal("a head names a seq other than the node's bound")
	}

	fetch := func(n uuid.UUID, after uint64) []*hubv1.StoredEntry {
		st := &stream[hubv1.StoredEntry]{ctx: ctxOf(n)}
		if err := w.svc.FetchEntries(&hubv1.FetchEntriesRequest{AfterSeq: after}, st); err != nil {
			t.Fatal(err)
		}
		return st.sent
	}
	if got := fetch(w.a, 0); len(got) != 2 || got[1].Seq != 2 {
		t.Fatalf("node a got %d entries", len(got))
	}
	if got := fetch(w.a, 2); len(got) != 0 {
		t.Fatal("node a was given an entry above its bound")
	}
	if got := fetch(w.b, 3); len(got) != 2 || got[0].Seq != 4 || !bytes.Equal(got[0].EntryBytes, w.log.rows[3].Payload) {
		t.Fatalf("node b got %v", got)
	}

	snap := func(n uuid.UUID, atLeast uint64) error {
		return w.svc.GetSnapshot(&hubv1.GetSnapshotRequest{AtLeastSeq: atLeast}, &stream[hubv1.BlobChunk]{ctx: ctxOf(n)})
	}
	if status.Code(snap(w.a, 0)) != codes.FailedPrecondition {
		t.Fatal("a snapshot above the bound was served")
	}
	if err := snap(w.b, 4); err != nil {
		t.Fatalf("snapshot for b: %v", err)
	}
	if status.Code(snap(w.b, 5)) != codes.FailedPrecondition {
		t.Fatal("a snapshot older than asked was served")
	}
}

// Before the release point is known the hub serves nothing and returns no head (L12).
// H-r1-9: a hub that does not hold the hub-decider lease signs no head.
func TestGetHeadIsRefusedWithoutTheLease(t *testing.T) {
	w := newWorld(t)
	w.bounds[w.a] = 3
	deciding := false
	w.svc.Deciding = func() bool { return deciding }
	if _, err := w.svc.GetHead(ctxOf(w.a), &hubv1.GetHeadRequest{}); status.Code(err) != codes.Unavailable {
		t.Fatalf("without the lease: %v", err)
	}
	deciding = true
	if _, err := w.svc.GetHead(ctxOf(w.a), &hubv1.GetHeadRequest{}); err != nil {
		t.Fatalf("with the lease: %v", err)
	}
}

func TestNothingIsServedWhileTheBoundIsUnknown(t *testing.T) {
	w := newWorld(t)
	if _, err := w.svc.GetHead(ctxOf(w.a), &hubv1.GetHeadRequest{}); status.Code(err) != codes.Unavailable {
		t.Fatalf("head: %v", err)
	}
	if err := w.svc.FetchEntries(&hubv1.FetchEntriesRequest{}, &stream[hubv1.StoredEntry]{ctx: ctxOf(w.a)}); status.Code(err) != codes.Unavailable {
		t.Fatalf("entries: %v", err)
	}
}

// A call that carries no node identity is refused, whatever the interceptors did before it.
func TestACallWithoutAnIdentityIsRefused(t *testing.T) {
	w := newWorld(t)
	if _, err := w.svc.GetHead(context.Background(), &hubv1.GetHeadRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("head: %v", err)
	}
}

func TestBlobResumesAtTheOffsetInChunksAndTheLastIsMarked(t *testing.T) {
	w := newWorld(t)
	data := bytes.Repeat([]byte("b"), hubxfer.ChunkBytes+100)
	sum := sha256.Sum256(data)
	w.files.put(t, hex.EncodeToString(sum[:]), data)

	st := &stream[hubv1.BlobChunk]{ctx: ctxOf(w.a)}
	if err := w.svc.FetchBlob(&hubv1.FetchBlobRequest{Hash: sum[:]}, st); err != nil {
		t.Fatal(err)
	}
	if len(st.sent) != 2 || st.sent[0].Last || !st.sent[1].Last || st.sent[1].Offset != hubxfer.ChunkBytes {
		t.Fatalf("chunks: %d", len(st.sent))
	}
	st = &stream[hubv1.BlobChunk]{ctx: ctxOf(w.a)}
	if err := w.svc.FetchBlob(&hubv1.FetchBlobRequest{Hash: sum[:], Offset: hubxfer.ChunkBytes}, st); err != nil || len(st.sent) != 1 || len(st.sent[0].Data) != 100 {
		t.Fatalf("resume: %v", err)
	}
	if err := w.svc.FetchBlob(&hubv1.FetchBlobRequest{Hash: sum[:], Offset: uint64(len(data)) + 1}, &stream[hubv1.BlobChunk]{ctx: ctxOf(w.a)}); status.Code(err) != codes.OutOfRange {
		t.Fatalf("offset past the end: %v", err)
	}
	if err := w.svc.FetchBlob(&hubv1.FetchBlobRequest{Hash: make([]byte, 32)}, &stream[hubv1.BlobChunk]{ctx: ctxOf(w.a)}); status.Code(err) != codes.NotFound {
		t.Fatalf("unknown blob: %v", err)
	}
	if err := w.svc.FetchBlob(&hubv1.FetchBlobRequest{Hash: []byte{1}}, &stream[hubv1.BlobChunk]{ctx: ctxOf(w.a)}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("short hash: %v", err)
	}
}

func TestBundleServesOnlyWhatTheNodeWantsByExactLookup(t *testing.T) {
	w := newWorld(t)
	w.wants.set(w.a, store.HubWanted{Kind: "node", Version: 3})
	get := func(k signv1.Kind, v uint64, p string, off uint64) (*stream[hubv1.BlobChunk], error) {
		st := &stream[hubv1.BlobChunk]{ctx: ctxOf(w.a)}
		return st, w.svc.FetchBundle(&hubv1.FetchBundleRequest{Kind: k, Version: v, Path: p, Offset: off}, st)
	}
	st, err := get(signv1.Kind_KIND_NODE, 3, "bin/x", 0)
	if err != nil || len(st.sent) != 2 || !st.sent[1].Last || len(st.sent[1].Data) != 5 {
		t.Fatalf("bundle: %v", err)
	}
	// Another node, which the gate lists nothing for, is told the bundle is not there although the same bundle is wanted of node a.
	st = &stream[hubv1.BlobChunk]{ctx: ctxOf(w.b)}
	if err := w.svc.FetchBundle(&hubv1.FetchBundleRequest{Kind: signv1.Kind_KIND_NODE, Version: 3, Path: "bin/x"}, st); status.Code(err) != codes.NotFound || len(st.sent) != 0 {
		t.Fatalf("a node that wants nothing: %v", err)
	}
	for name, c := range map[string]struct {
		k signv1.Kind
		v uint64
		p string
	}{
		"another kind":    {signv1.Kind_KIND_FILTERS, 3, "bin/x"},
		"another version": {signv1.Kind_KIND_NODE, 4, "bin/x"},
		"another path":    {signv1.Kind_KIND_NODE, 3, "../x"},
	} {
		if _, err := get(c.k, c.v, c.p, 0); status.Code(err) != codes.NotFound {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// O2b-r1-2.1: a bundle whose manifest could not be checked for want of a place is Unavailable, which a node retries, and not NotFound,
// which it takes as "no such bundle".
//
// Fails if: FetchBundle maps every OpenBundleFile error to NotFound.
func TestBundleBusyIsUnavailableNotNotFound(t *testing.T) {
	w := newWorld(t)
	w.wants.set(w.a, store.HubWanted{Kind: "node", Version: 77})
	st := &stream[hubv1.BlobChunk]{ctx: ctxOf(w.a)}
	err := w.svc.FetchBundle(&hubv1.FetchBundleRequest{Kind: signv1.Kind_KIND_NODE, Version: 77, Path: "bin/x"}, st)
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("a busy bundle: %v", err)
	}
}

// The gate of p6-ops 7.1: manifest.json included, a kind and version that is not in the calling node's wanted_bundles at that call is NotFound, so a
// services or filters bundle (never fetchable), an unwanted version of a wanted kind, a want that was taken away and a node with no want at all get
// no byte; a gate that cannot be read is Unavailable, never an answer of "not wanted".
//
// Fails if: the kind and version are not both compared, the gate is read once and remembered, or a read error is NotFound.
func TestBundleIsGatedByTheNodesWantsAtEachCall(t *testing.T) {
	w := newWorld(t)
	get := func(n uuid.UUID, k signv1.Kind, v uint64, p string) (*stream[hubv1.BlobChunk], error) {
		st := &stream[hubv1.BlobChunk]{ctx: ctxOf(n)}
		return st, w.svc.FetchBundle(&hubv1.FetchBundleRequest{Kind: k, Version: v, Path: p}, st)
	}
	w.wants.set(w.a, store.HubWanted{Kind: "node", Version: 3}, store.HubWanted{Kind: "geoip", Version: 9})
	if st, err := get(w.a, signv1.Kind_KIND_NODE, 3, "bin/x"); err != nil || len(st.sent) == 0 {
		t.Fatalf("a wanted bundle: %v", err)
	}
	// The kind and the version are compared together: node 9 and geoip 3 are each listed under the other kind only.
	for name, c := range map[string]struct {
		k signv1.Kind
		v uint64
	}{
		"geoip at the node's version": {signv1.Kind_KIND_GEOIP, 3},
		"node at the geoip's version": {signv1.Kind_KIND_NODE, 9},
		"services":                    {signv1.Kind_KIND_SERVICES, 3},
		"filters":                     {signv1.Kind_KIND_FILTERS, 3},
		"unspecified":                 {signv1.Kind_KIND_UNSPECIFIED, 3},
		"version zero":                {signv1.Kind_KIND_NODE, 0},
	} {
		st, err := get(w.a, c.k, c.v, "bin/x")
		if status.Code(err) != codes.NotFound || len(st.sent) != 0 {
			t.Errorf("%s: %v (%d chunks)", name, err, len(st.sent))
		}
	}
	// Taken away: the very next call finds nothing.
	w.wants.set(w.a)
	if st, err := get(w.a, signv1.Kind_KIND_NODE, 3, "bin/x"); status.Code(err) != codes.NotFound || len(st.sent) != 0 {
		t.Fatalf("a want that was taken away: %v", err)
	}
	// An unreadable gate is a retry.
	w.wants.set(w.a, store.HubWanted{Kind: "node", Version: 3})
	w.wants.mu.Lock()
	w.wants.err = fmt.Errorf("database down")
	w.wants.mu.Unlock()
	if _, err := get(w.a, signv1.Kind_KIND_NODE, 3, "bin/x"); status.Code(err) != codes.Unavailable {
		t.Fatalf("an unreadable gate: %v", err)
	}
	// A service with no gate wired serves nothing.
	open := hubxfer.New(hubxfer.Service{Log: w.log, Bounds: w.bounds, Files: w.files, Bundles: bundles{t.TempDir()}, Now: time.Now})
	if err := open.FetchBundle(&hubv1.FetchBundleRequest{Kind: signv1.Kind_KIND_NODE, Version: 3, Path: "bin/x"}, &stream[hubv1.BlobChunk]{ctx: ctxOf(w.a)}); status.Code(err) != codes.NotFound {
		t.Fatalf("no gate: %v", err)
	}
}

// All of one node's transfer streams share one bucket: after the burst is spent, the next chunk waits for the rate.
func TestPacingIsPerNodeAndNotPerStream(t *testing.T) {
	w := newWorld(t)
	data := bytes.Repeat([]byte("p"), 6*hubxfer.ChunkBytes)
	sum := sha256.Sum256(data)
	w.files.put(t, hex.EncodeToString(sum[:]), data)
	start := time.Now()
	for i := 0; i < 3; i++ {
		if err := w.svc.FetchBlob(&hubv1.FetchBlobRequest{Hash: sum[:]}, &stream[hubv1.BlobChunk]{ctx: ctxOf(w.a)}); err != nil {
			t.Fatal(err)
		}
	}
	// 18 chunks of 256 KiB = 4.5 MiB; the burst is 1 MiB and the rate 8 MiB/s, so about 0.4 s must pass.
	if d := time.Since(start); d < 250*time.Millisecond {
		t.Fatalf("4.5 MiB went out in %v: not paced", d)
	}
}

// H-r1-6: a file is read through the handle it was checked on, so a damaged file is refused, a file larger than a profile blob
// (the catalog's filter tables share the volume) is not served through the blob door, and the bytes are the file's.
func TestBlobIsCheckedAndBoundedAndNeverReadWhole(t *testing.T) {
	w := newWorld(t)
	good := bytes.Repeat([]byte("g"), 3*hubxfer.ChunkBytes+7)
	sum := sha256.Sum256(good)
	w.files.put(t, hex.EncodeToString(sum[:]), good)
	st := &stream[hubv1.BlobChunk]{ctx: ctxOf(w.a)}
	if err := w.svc.FetchBlob(&hubv1.FetchBlobRequest{Hash: sum[:]}, st); err != nil {
		t.Fatal(err)
	}
	var got []byte
	for _, c := range st.sent {
		got = append(got, c.Data...)
	}
	if !bytes.Equal(got, good) || !st.sent[len(st.sent)-1].Last {
		t.Fatalf("served %d bytes of %d", len(got), len(good))
	}
	// A file whose bytes are not its name: refused, nothing sent.
	bad := sha256.Sum256([]byte("name"))
	w.files.put(t, hex.EncodeToString(bad[:]), []byte("other bytes"))
	st = &stream[hubv1.BlobChunk]{ctx: ctxOf(w.a)}
	if err := w.svc.FetchBlob(&hubv1.FetchBlobRequest{Hash: bad[:]}, st); status.Code(err) != codes.Unavailable || len(st.sent) != 0 {
		t.Fatalf("a damaged file: %v, %d chunks", err, len(st.sent))
	}
	// A file above the blob cap is not served here, whatever its bytes (a sparse file: no disk is spent).
	big := sha256.Sum256([]byte("big"))
	fl, err := os.Create(filepath.Join(w.files.dir, hex.EncodeToString(big[:])))
	if err != nil {
		t.Fatal(err)
	}
	if err := fl.Truncate(hubxfer.MaxBlobBytes + 1); err != nil {
		t.Skipf("no sparse file here: %v", err)
	}
	fl.Close()
	st = &stream[hubv1.BlobChunk]{ctx: ctxOf(w.a)}
	if err := w.svc.FetchBlob(&hubv1.FetchBlobRequest{Hash: big[:]}, st); status.Code(err) != codes.NotFound || len(st.sent) != 0 {
		t.Fatalf("a file above the blob cap: %v", err)
	}
}

// H-r1-6: the payloads of FetchEntries are counted against one budget for the hub. A call that cannot get its share stops
// waiting when its stream ends, and reads nothing from the log.
func TestFetchEntriesWaitsForTheHubWideBudgetAndReadsNothingUntilItHasIt(t *testing.T) {
	w := newWorld(t)
	w.bounds[w.a], w.bounds[w.b] = 5, 5
	release := make(chan struct{})
	inSend := make(chan struct{}, 1)
	var holders []chan struct{}
	for i := 0; i < hubxfer.FetchBudget/(hubxfer.MaxFetchBytes+wire.MaxEntrySize); i++ {
		node := uuid.New() // one share per node: four holders are four nodes
		w.bounds[node] = 5
		done := make(chan struct{})
		holders = append(holders, done)
		go func() {
			defer close(done)
			_ = w.svc.FetchEntries(&hubv1.FetchEntriesRequest{AfterSeq: 0, Limit: 1}, &blockingStream{
				stream: stream[hubv1.StoredEntry]{ctx: ctxOf(node)}, entered: inSend, release: release})
		}()
		testwait.Receive(t, inSend, 5*time.Second, "a call holds its share while it sends")
	}
	reads := w.log.reads.Load()
	ctx, cancel := context.WithCancel(ctxOf(w.b))
	waiter := make(chan error, 1)
	go func() {
		waiter <- w.svc.FetchEntries(&hubv1.FetchEntriesRequest{Limit: 1}, &stream[hubv1.StoredEntry]{ctx: ctx})
	}()
	cancel()
	if err := testwait.Receive(t, waiter, 5*time.Second, "a call with no share ends when its stream does"); status.Code(err) != codes.Canceled {
		t.Fatalf("the waiting call: %v", err)
	}
	if w.log.reads.Load() != reads {
		t.Fatal("a call that never got its share read the log")
	}
	close(release)
	for _, d := range holders {
		testwait.Receive(t, d, 5*time.Second, "the holders finish")
	}
}

// blockingStream holds a call inside its first Send until release is closed.
type blockingStream struct {
	stream[hubv1.StoredEntry]
	entered chan struct{}
	release chan struct{}
}

func (b *blockingStream) Send(m *hubv1.StoredEntry) error {
	select {
	case b.entered <- struct{}{}:
	default:
	}
	<-b.release
	return b.stream.Send(m)
}

// holdShares starts one blocked FetchEntries per node and returns when every one is inside its Send, holding a share.
func holdShares(t *testing.T, w *world, svc *hubxfer.Service, n int, release chan struct{}) (nodes []uuid.UUID, done []chan struct{}) {
	t.Helper()
	inSend := make(chan struct{}, 1)
	for i := 0; i < n; i++ {
		node := uuid.New()
		w.bounds[node] = 5
		nodes = append(nodes, node)
		d := make(chan struct{})
		done = append(done, d)
		go func() {
			defer close(d)
			_ = svc.FetchEntries(&hubv1.FetchEntriesRequest{Limit: 1}, &blockingStream{
				stream: stream[hubv1.StoredEntry]{ctx: ctxOf(node)}, entered: inSend, release: release})
		}()
		testwait.Receive(t, inSend, 5*time.Second, "a call holds its share while it sends")
	}
	return nodes, done
}

func withTimes(w *world, wait, hold time.Duration) *hubxfer.Service {
	return hubxfer.New(hubxfer.Service{Log: w.log, Bounds: w.bounds, Files: w.files, Now: time.Now, FetchWait: wait, FetchHold: hold})
}

// H-r2-3, H-r3-2: a node holds one share at a time, so the eight transfer slots of one node cannot add up to the hub's whole
// budget. A newer call of the node takes the slot over and ends the older one, which may be stuck behind a connection the hub has
// not seen die; another node's call is not touched.
func TestANodeHoldsOneFetchShareAndANewerCallTakesItOver(t *testing.T) {
	w := newWorld(t)
	w.bounds[w.a], w.bounds[w.b] = 5, 5
	release := make(chan struct{})
	defer close(release)
	inSend := make(chan struct{}, 1)
	first := make(chan error, 1)
	go func() {
		first <- w.svc.FetchEntries(&hubv1.FetchEntriesRequest{Limit: 1}, &blockingStream{
			stream: stream[hubv1.StoredEntry]{ctx: ctxOf(w.a)}, entered: inSend, release: release})
	}()
	testwait.Receive(t, inSend, 5*time.Second, "the first call holds its share")
	other := make(chan error, 1)
	go func() {
		other <- w.svc.FetchEntries(&hubv1.FetchEntriesRequest{Limit: 1}, &blockingStream{
			stream: stream[hubv1.StoredEntry]{ctx: ctxOf(w.b)}, entered: inSend, release: release})
	}()
	testwait.Receive(t, inSend, 5*time.Second, "another node's call holds its own share")
	st := &stream[hubv1.StoredEntry]{ctx: ctxOf(w.a)}
	if err := w.svc.FetchEntries(&hubv1.FetchEntriesRequest{Limit: 2}, st); err != nil || len(st.sent) != 2 {
		t.Fatalf("a second call of the same node: %v, %d entries", err, len(st.sent))
	}
	if err := testwait.Receive(t, first, 5*time.Second, "the older call ends when the newer takes over"); status.Code(err) != codes.Canceled {
		t.Fatalf("the older call: %v", err)
	}
	select {
	case err := <-other:
		t.Fatalf("another node's call was ended: %v", err)
	default:
	}
	// The older call's exit did not free the newer call's slot: the slot is the newer call's until it ends, and free after.
	if err := w.svc.FetchEntries(&hubv1.FetchEntriesRequest{Limit: 1}, &stream[hubv1.StoredEntry]{ctx: ctxOf(w.a)}); err != nil {
		t.Fatalf("a call after the others ended: %v", err)
	}
}

// H-r3-1: the agent resets its connection when a transfer call gets no item for its idle time (30 s, agent/transfer IdleTimeout,
// its timer starts before the request is sent), so the hub's busy answer reaches a queued node only when the wait is well under it.
func TestFetchWaitIsWellUnderTheNodesIdleTime(t *testing.T) {
	const nodeIdle = 30 * time.Second
	if hubxfer.FetchWait*3/2 > nodeIdle {
		t.Fatalf("FetchWait %v is too near the node's idle time %v: the agent would reset before the answer comes", hubxfer.FetchWait, nodeIdle)
	}
}

// H-r2-1: a reader that never takes its data loses its share at the deadline, and another node's call goes through. The Send
// of the stalled calls never returns on its own; the handler must return at the deadline without it.
func TestAStalledReaderLosesItsFetchShareAtTheDeadline(t *testing.T) {
	w := newWorld(t)
	svc := withTimes(w, 10*time.Second, 200*time.Millisecond)
	release := make(chan struct{})
	defer close(release)
	_, done := holdShares(t, w, svc, hubxfer.FetchBudget/(hubxfer.MaxFetchBytes+wire.MaxEntrySize), release)
	w.bounds[w.b] = 5
	st := &stream[hubv1.StoredEntry]{ctx: ctxOf(w.b)}
	if err := svc.FetchEntries(&hubv1.FetchEntriesRequest{Limit: 2}, st); err != nil {
		t.Fatalf("another node's call behind four stalled ones: %v", err)
	}
	if len(st.sent) != 2 {
		t.Fatalf("the other node got %d entries", len(st.sent))
	}
	for _, d := range done {
		testwait.Receive(t, d, 5*time.Second, "a stalled call returns at its deadline")
	}
}

// H-r2-1: a call that cannot get a share stops waiting after FetchWait and tells the node to retry.
func TestAFetchWaitsOnlyForTheWaitBound(t *testing.T) {
	w := newWorld(t)
	svc := withTimes(w, 100*time.Millisecond, time.Minute)
	release := make(chan struct{})
	defer close(release)
	holdShares(t, w, svc, hubxfer.FetchBudget/(hubxfer.MaxFetchBytes+wire.MaxEntrySize), release)
	w.bounds[w.b] = 5
	err := svc.FetchEntries(&hubv1.FetchEntriesRequest{Limit: 1}, &stream[hubv1.StoredEntry]{ctx: ctxOf(w.b)})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("a call with no share: %v", err)
	}
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func fetchAll(t *testing.T, w *world, svc *hubxfer.Service, sum [32]byte, offset uint64) (*stream[hubv1.BlobChunk], error) {
	t.Helper()
	st := &stream[hubv1.BlobChunk]{ctx: ctxOf(w.a)}
	return st, svc.FetchBlob(&hubv1.FetchBlobRequest{Hash: sum[:], Offset: offset}, st)
}

// H-r2-2, H-r2-4: hashing is paid for once. A call that sends no byte does not hash at all; a file that was hashed is not hashed
// again until VerifiedKeep passes or the file's size or modification time changes.
func TestHashingIsNotRepeatedForAVerifiedFile(t *testing.T) {
	w := newWorld(t)
	clk := &clock{t: time.Now()}
	svc := hubxfer.New(hubxfer.Service{Log: w.log, Bounds: w.bounds, Files: w.files, Now: clk.Now})
	data := bytes.Repeat([]byte("h"), 1000)
	sum := sha256.Sum256(data)
	name := filepath.Join(w.files.dir, hex.EncodeToString(sum[:]))
	w.files.put(t, hex.EncodeToString(sum[:]), data)
	if _, err := fetchAll(t, w, svc, sum, 0); err != nil {
		t.Fatal(err)
	}
	damaged := bytes.Repeat([]byte("d"), 1000)
	mod := time.Now().Add(-time.Hour)
	damage := func(mt time.Time) {
		if err := os.WriteFile(name, damaged, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(name, mt, mt); err != nil {
			t.Fatal(err)
		}
	}
	// A verified file that is unchanged by size and time is not hashed again: the damaged bytes are not looked at.
	st0, _ := os.Stat(name)
	damage(st0.ModTime())
	if _, err := fetchAll(t, w, svc, sum, 0); err != nil {
		t.Fatalf("a verified file within the memo: %v", err)
	}
	// A changed modification time is a different file: it is hashed and refused.
	damage(mod)
	if _, err := fetchAll(t, w, svc, sum, 0); status.Code(err) != codes.Unavailable {
		t.Fatalf("a file whose time changed: %v", err)
	}
	// So is a memo that has expired.
	good := hubxfer.VerifiedKeep
	w.files.put(t, hex.EncodeToString(sum[:]), data)
	if _, err := fetchAll(t, w, svc, sum, 0); err != nil {
		t.Fatal(err)
	}
	st1, _ := os.Stat(name)
	damage(st1.ModTime())
	clk.add(good + time.Second)
	if _, err := fetchAll(t, w, svc, sum, 0); status.Code(err) != codes.Unavailable {
		t.Fatalf("a file after the memo expired: %v", err)
	}
	// An offset at the end sends one empty last chunk and costs no hash: a damaged file is not even looked at.
	st, err := fetchAll(t, w, svc, sum, uint64(len(damaged)))
	if err != nil || len(st.sent) != 1 || !st.sent[0].Last || len(st.sent[0].Data) != 0 {
		t.Fatalf("an offset at the end: %v, %d chunks", err, len(st.sent))
	}
}
