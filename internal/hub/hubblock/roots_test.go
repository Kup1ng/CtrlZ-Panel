package hubblock

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

type fakeRows struct {
	rows   map[uuid.UUID][]byte // tenant -> spki, nil for an empty row
	der    map[uuid.UUID][]byte
	writes int
}

func (f *fakeRows) HubBlockRoots(context.Context) (out []store.BlockRoot, _ error) {
	for t, s := range f.rows {
		out = append(out, store.BlockRoot{Tenant: t, SPKI: s})
	}
	return out, nil
}

func (f *fakeRows) HubBlockRootsEmpty(context.Context) (out []uuid.UUID, _ error) {
	for t, s := range f.rows {
		if s == nil {
			out = append(out, t)
		}
	}
	return out, nil
}

func (f *fakeRows) HubBlockRootSet(_ context.Context, t uuid.UUID, der, spki []byte, _, _ time.Time) (bool, error) {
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
