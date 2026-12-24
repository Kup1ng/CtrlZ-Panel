package hubxfer_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// gate is a Restart whose answer a test sets.
type gate struct {
	wanted bool
	err    error
}

func (g *gate) LogRestartWanted(context.Context) (bool, error) { return g.wanted, g.err }

// TestGetHeadWaitsForTheLogRestart: while a restore's log restart is wanted (9.8) GetHead answers Unavailable to every node, whatever its
// bound; a read of the flag that fails closes the gate too; once the flag is clear the same call answers a head again. A gate that was
// dropped from GetHead, or one that opens on an error, fails here.
func TestGetHeadWaitsForTheLogRestart(t *testing.T) {
	w := newWorld(t)
	w.bounds[w.a], w.bounds[w.b] = 3, 5
	g := &gate{wanted: true}
	w.svc.Restart = g
	for _, n := range []struct {
		name string
		id   uuid.UUID
	}{{"a", w.a}, {"b", w.b}} {
		if _, err := w.svc.GetHead(ctxOf(n.id), &hubv1.GetHeadRequest{}); status.Code(err) != codes.Unavailable {
			t.Fatalf("node %s while the restart is wanted: %v, want Unavailable", n.name, err)
		}
	}
	g.wanted, g.err = false, errors.New("database down")
	if _, err := w.svc.GetHead(ctxOf(w.a), &hubv1.GetHeadRequest{}); status.Code(err) != codes.Unavailable {
		t.Fatalf("a flag that cannot be read: %v, want Unavailable", err)
	}
	g.err = nil
	if _, err := w.svc.GetHead(ctxOf(w.a), &hubv1.GetHeadRequest{}); err != nil {
		t.Fatalf("after the restart: %v", err)
	}
}

// TestTheLogRestartGateLeavesTheOtherDoorsAlone: FetchEntries and GetSnapshot are not gated (9.8 names GetHead and Control): a node reaches
// them only after a head it was given, so there is nothing to hold back, and a gate there would stop a node that is already reading.
func TestTheLogRestartGateLeavesTheOtherDoorsAlone(t *testing.T) {
	w := newWorld(t)
	w.bounds[w.a] = 3
	w.svc.Restart = &gate{wanted: true}
	srv := &stream[hubv1.StoredEntry]{ctx: ctxOf(w.a)}
	if err := w.svc.FetchEntries(&hubv1.FetchEntriesRequest{AfterSeq: 0}, srv); err != nil {
		t.Fatalf("FetchEntries while the restart is wanted: %v", err)
	}
}
