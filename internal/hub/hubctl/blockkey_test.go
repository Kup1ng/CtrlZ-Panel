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
