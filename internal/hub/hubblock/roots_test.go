package hubblock

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

type fakeRows struct {
	mu     sync.Mutex
	rows   map[uuid.UUID][]byte // tenant -> spki, nil for an empty row
	der    map[uuid.UUID][]byte
	writes int
}

func (f *fakeRows) HubBlockRoots(context.Context) (out []store.BlockRoot, _ error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for t, s := range f.rows {
		out = append(out, store.BlockRoot{Tenant: t, SPKI: s})
	}
	return out, nil
}

func (f *fakeRows) HubBlockRootsEmpty(context.Context) (out []uuid.UUID, _ error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for t, s := range f.rows {
		if s == nil {
			out = append(out, t)
		}
	}
	return out, nil
}

func (f *fakeRows) HubBlockRootSet(_ context.Context, t uuid.UUID, der, spki []byte, _, _ time.Time) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rows[t], f.der[t] = spki, der
	f.writes++
	return true, nil
}

func TestEmptyRowsGetTheirOwnRootAndOthersAreLeftAlone(t *testing.T) {
	a := mustAuth(t, 1)
	ta, tb := uuid.New(), uuid.New()
	have, _ := a.RootSPKI(tb)
	f := &fakeRows{rows: map[uuid.UUID][]byte{ta: nil, tb: have}, der: map[uuid.UUID][]byte{}}
	r := &Roots{Auth: a, Store: f, Now: func() time.Time { return now }}
	r.Pass(context.Background())
	if f.writes != 1 || f.rows[ta] == nil || f.der[tb] != nil {
		t.Fatalf("writes %d: the pass touched a row that had its root", f.writes)
	}
	if want, _ := a.RootSPKI(ta); string(f.rows[ta]) != string(want) {
		t.Fatal("the root written is not the account's")
	}
	// The start pass finds nothing wrong now.
	r.Start(context.Background())
	if f.writes != 1 {
		t.Fatalf("the start pass rewrote %d rows of the right key", f.writes-1)
	}
}

func TestANewBlockRootKeyIssuesEveryRowAgain(t *testing.T) {
	old, rotated := mustAuth(t, 1), mustAuth(t, 2)
	ta, tb := uuid.New(), uuid.New()
	sa, _ := old.RootSPKI(ta)
	sb, _ := old.RootSPKI(tb)
	f := &fakeRows{rows: map[uuid.UUID][]byte{ta: sa, tb: sb}, der: map[uuid.UUID][]byte{}}
	(&Roots{Auth: rotated, Store: f, Now: func() time.Time { return now }}).Start(context.Background())
	if f.writes != 2 {
		t.Fatalf("%d rows issued again, want 2", f.writes)
	}
	for _, tn := range []uuid.UUID{ta, tb} {
		want, _ := rotated.RootSPKI(tn)
		if string(f.rows[tn]) != string(want) {
			t.Fatal("a row is not under the new key")
		}
	}
	// A root of the old key no longer signs an intermediate under the new key.
	oldRoot, _ := old.IssueRoot(ta, now)
	if _, err := rotated.IssueIntermediate(ta, oldRoot.DER, nil, now); err == nil {
		t.Fatal("an intermediate under a root of the old key")
	}
}

// flakyRows fails the first reads of the table, like a database that blinks while the hub starts.
type flakyRows struct {
	*fakeRows
	failReads atomic.Int32
}

func (f *flakyRows) HubBlockRoots(ctx context.Context) ([]store.BlockRoot, error) {
	if f.failReads.Add(-1) >= 0 {
		return nil, errors.New("blink")
	}
	return f.fakeRows.HubBlockRoots(ctx)
}

// A read that fails at the start must not leave a rotation unfinished until the next restart: Run compares every row again on
// its next pass (B7-r1-3, B7-r1-7).
func TestARotationFinishesAfterAReadFailedAtStart(t *testing.T) {
	old, rotated := mustAuth(t, 1), mustAuth(t, 2)
	ta := uuid.New()
	sa, _ := old.RootSPKI(ta)
	f := &flakyRows{fakeRows: &fakeRows{rows: map[uuid.UUID][]byte{ta: sa}, der: map[uuid.UUID][]byte{}}}
	f.failReads.Store(1)
	r := &Roots{Auth: rotated, Store: f, Now: func() time.Time { return now }, Every: time.Millisecond}
	if r.Start(context.Background()) {
		t.Fatal("a start whose read failed said it was complete")
	}
	f.failReads.Store(1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	want, _ := rotated.RootSPKI(ta)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		f.fakeRows.mu.Lock()
		ok := string(f.fakeRows.rows[ta]) == string(want)
		f.fakeRows.mu.Unlock()
		if ok {
			break
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	f.fakeRows.mu.Lock()
	defer f.fakeRows.mu.Unlock()
	if string(f.fakeRows.rows[ta]) != string(want) {
		t.Fatal("the row of the old key was never issued again")
	}
}
