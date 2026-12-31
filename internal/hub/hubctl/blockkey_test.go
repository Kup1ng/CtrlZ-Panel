package hubctl_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubblock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubctl"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// B7-r1-9: a node revoked a moment ago gets no intermediate. The answer to a BlockKeyRequest judges the node's standing from a read
// made when the request is handled, not from the gated read of the last 5 s, so a revocation that has committed is seen at once.
func TestARevokedNodeGetsNoBlockIntermediateEvenInsideTheGateCache(t *testing.T) {
	w := newWorld(t, free{}, nil)
	n := newNode(t)
	w.active(n)
	done := w.open(n)
	n.in <- heartbeat(0)
	auth, err := hubblock.New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	tenant := uuid.New()
	root, err := auth.IssueRoot(tenant, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// Wait until the stream has been through its first gated read, so the next read is the cached one.
	for got := false; !got; {
		got = next(t, n).GetNodeConfig() != nil
	}
	sender := &hubctl.BlockKeySender{Server: w.srv, Auth: auth, Now: time.Now}
	if err := sender.Send(context.Background(), n.id, tenant, root.DER); err != nil {
		t.Fatalf("an active node: %v", err)
	}
	for found := false; !found; {
		if cb := next(t, n).GetCertBundle(); cb != nil && cb.Use == hubv1.CertUse_CERT_USE_BLOCK_INTERMEDIATE {
			found = true
		}
	}
	w.st.mu.Lock()
	r := w.st.reads[n.id]
	r.Status = "revoked"
	w.st.reads[n.id] = r
	w.st.mu.Unlock()
	if err := sender.Send(context.Background(), n.id, tenant, root.DER); err == nil {
		t.Fatal("a node revoked a moment ago was given an intermediate")
	}
	n.peer.cancel()
	<-done
}

// loaderFunc is a ConfigLoader made of a function.
type loaderFunc func(context.Context, uuid.UUID) (store.HubConfigRead, error)

func (f loaderFunc) HubConfigLoad(ctx context.Context, id uuid.UUID) (store.HubConfigRead, error) {
	return f(ctx, id)
}

// G-PG1-26: the fresh read of an answer goes where the sender was told (the outside pool), and not on the Control server's store.
func TestTheFreshReadOfAnIntermediateUsesTheLoaderItWasGiven(t *testing.T) {
	w := newWorld(t, free{}, nil)
	n := newNode(t)
	w.active(n)
	done := w.open(n)
	n.in <- heartbeat(0)
	auth, err := hubblock.New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	tenant := uuid.New()
	root, err := auth.IssueRoot(tenant, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for got := false; !got; {
		got = next(t, n).GetNodeConfig() != nil
	}
	w.st.mu.Lock()
	active := w.st.reads[n.id] // the Control server's store keeps saying active
	w.st.mu.Unlock()
	revoked := active
	revoked.Status = "revoked"
	reads := 0
	sender := &hubctl.BlockKeySender{Server: w.srv, Auth: auth, Now: time.Now,
		Load: loaderFunc(func(context.Context, uuid.UUID) (store.HubConfigRead, error) { reads++; return revoked, nil })}
	if err := sender.Send(context.Background(), n.id, tenant, root.DER); err == nil {
		t.Fatal("a node the loader calls revoked was given an intermediate")
	}
	if reads != 1 {
		t.Fatalf("the loader was read %d times, want 1", reads)
	}
	sender.Load = loaderFunc(func(context.Context, uuid.UUID) (store.HubConfigRead, error) { return active, nil })
	if err := sender.Send(context.Background(), n.id, tenant, root.DER); err != nil {
		t.Fatalf("the loader says active: %v", err)
	}
	n.peer.cancel()
	<-done
}
