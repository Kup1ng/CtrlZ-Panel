package hubctl_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

const freeBind = hubv1.NodeFault_NODE_FAULT_FREE_BIND_FAILED

func heartbeatWithFaults(faults ...hubv1.NodeFault) *hubv1.NodeMessage {
	m := heartbeat(0)
	m.GetHeartbeat().Faults = faults
	return m
}

// waitFault waits for the hub to hear a Heartbeat, which the reader handles in order, so the answer is read after it.
func waitFault(t *testing.T, check func() bool, want bool) {
	t.Helper()
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		if check() == want {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("the fault stayed %v, want %v", !want, want)
}

// D83 choice (2): the hub keeps a node's faults from its Heartbeats. A fault is set by the Heartbeat that carries it, cleared by the
// first that does not, dropped when the stream ends, and never read from another node's stream.
func TestTheHubKeepsEachNodesFaultsFromItsHeartbeats(t *testing.T) {
	w := newWorld(t, free{}, nil)
	a, b := newNode(t), newNode(t)
	w.active(a)
	w.active(b)
	w.roll.SetOrder([]uuid.UUID{a.id, b.id})
	doneA, doneB := w.open(a), w.open(b)

	if w.srv.HasFault(a.id, freeBind) {
		t.Fatal("a fault before any Heartbeat")
	}
	a.in <- heartbeatWithFaults(freeBind, hubv1.NodeFault_NODE_FAULT_XRAY_STUCK)
	b.in <- heartbeat(0)
	waitFault(t, func() bool { return w.srv.HasFault(a.id, freeBind) }, true)
	if !w.srv.HasFault(a.id, hubv1.NodeFault_NODE_FAULT_XRAY_STUCK) {
		t.Error("the second fault of the same Heartbeat was lost")
	}
	// The fault of A says nothing of B, which has sent a Heartbeat of its own with none.
	if w.srv.HasFault(b.id, freeBind) {
		t.Fatal("the fault of one node was read for another")
	}

	// The next Heartbeat is the whole truth: a value it leaves out is cleared, and one it keeps stays.
	a.in <- heartbeatWithFaults(freeBind)
	waitFault(t, func() bool { return w.srv.HasFault(a.id, hubv1.NodeFault_NODE_FAULT_XRAY_STUCK) }, false)
	if !w.srv.HasFault(a.id, freeBind) {
		t.Fatal("a fault the node still reports was cleared")
	}
	a.in <- heartbeat(0)
	waitFault(t, func() bool { return w.srv.HasFault(a.id, freeBind) }, false)

	// A fault does not outlive its stream: a node that went quiet is not read as failing.
	a.in <- heartbeatWithFaults(freeBind)
	waitFault(t, func() bool { return w.srv.HasFault(a.id, freeBind) }, true)
	a.cancel()
	<-doneA
	if w.srv.HasFault(a.id, freeBind) {
		t.Fatal("the fault stayed after its stream ended")
	}
	b.cancel()
	<-doneB
}

// A new stream of a node starts with no fault: what the old one said is not carried over, and a revoked node, whose stream the gated
// read ends, is forgotten the same way.
func TestANewStreamStartsWithNoFaultAndARevokedNodeIsForgotten(t *testing.T) {
	w := newWorld(t, free{}, nil)
	n := newNode(t)
	w.active(n)
	first := w.open(n)
	n.in <- heartbeatWithFaults(freeBind)
	waitFault(t, func() bool { return w.srv.HasFault(n.id, freeBind) }, true)

	second := newNodeLike(n)
	done2 := make(chan error, 1)
	go func() { done2 <- w.srv.Control(second) }()
	<-first
	if w.srv.HasFault(n.id, freeBind) {
		t.Fatal("the new stream inherited the fault of the old one")
	}
	second.in <- heartbeatWithFaults(freeBind)
	waitFault(t, func() bool { return w.srv.HasFault(n.id, freeBind) }, true)

	second.cancel()
	<-done2
	if w.srv.HasFault(n.id, freeBind) {
		t.Fatal("the fault stayed after the stream ended")
	}
}

// A revoked node's stream ends at its first gated read (G2), and nothing it said stays behind.
func TestARevokedNodesFaultIsNotKept(t *testing.T) {
	w := newWorld(t, free{}, nil)
	n := newNode(t)
	w.st.reads[n.id] = store.HubConfigRead{Found: true, Status: "revoked", SPKI: n.spki()}
	done := w.open(n)
	n.in <- heartbeatWithFaults(freeBind)
	select {
	case <-done:
	case <-time.After(wait):
		t.Fatal("the stream of a revoked node did not end")
	}
	if w.srv.HasFault(n.id, freeBind) {
		t.Fatal("a revoked node kept its fault")
	}
}

// newNodeLike is a second stream of the same node, as TestANewStreamEndsTheOlder builds it.
func newNodeLike(n *node) *node {
	p := &peer{in: make(chan *hubv1.NodeMessage, 16), out: make(chan *hubv1.HubMessage, 64), release: make(chan struct{})}
	p.ctx, p.cancel = context.WithCancel(n.ctx)
	return &node{id: n.id, key: n.key, peer: p}
}
