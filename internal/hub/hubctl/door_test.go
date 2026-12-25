package hubctl_test

import (
	"slices"
	"sync"
	"testing"

	"github.com/google/uuid"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubctl"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// intakeLog keeps what the door let through to the consumers of a stream's messages.
type intakeLog struct {
	mu   sync.Mutex
	seqs []uint64 // the rev_seq of each RevocationAck
	all  int      // every message, Heartbeats not counted
}

func (l *intakeLog) Offer(_ uuid.UUID, m *hubv1.NodeMessage) {
	if m.GetHeartbeat() != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.all++
	if a := m.GetRevocationAck(); a != nil {
		l.seqs = append(l.seqs, a.RevSeq)
	}
}

func (l *intakeLog) seen() (int, []uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.all, slices.Clone(l.seqs)
}

// p4-nodes 11.2 N1: what a node sends is validated at the Control door, and a message the validator refuses reaches no
// handler. The completeness of the validator itself is a test of shared/wire; this one holds the hub's call of it. Mutation it
// catches: the door does not validate, so an ApplyResult of an impossible apply time reaches the rollout, which counts it as a
// fault of its own because no such entry was written, and it and a RevocationAck with no rev_seq reach the intake.
func TestAMessageTheValidatorRefusesReachesNoHandler(t *testing.T) {
	in := &intakeLog{}
	w := newWorld(t, free{}, func(c *hubctl.Config) { c.Intake = in })
	n := newNode(t)
	w.active(n)
	w.open(n)
	ack := func(seq uint64) *hubv1.NodeMessage {
		return &hubv1.NodeMessage{Body: &hubv1.NodeMessage_RevocationAck{RevocationAck: &hubv1.RevocationAck{RevSeq: seq}}}
	}
	n.in <- heartbeat(0)
	n.in <- &hubv1.NodeMessage{Body: &hubv1.NodeMessage_ApplyResult{ApplyResult: &hubv1.ApplyResult{Seq: 5, Ok: true, ApplyMs: wire.MaxApplyMillis + 1}}}
	n.in <- ack(0)
	// One stream is read in order: once this one is through, the two before it have been judged.
	n.in <- ack(7)
	testwait.Until(t, wait, "the valid message behind the two bad ones", func() bool {
		_, seqs := in.seen()
		return slices.Contains(seqs, 7)
	})
	if all, seqs := in.seen(); all != 1 || !slices.Equal(seqs, []uint64{7}) {
		t.Errorf("the intake took %d messages with rev_seq %v, want the one valid ack", all, seqs)
	}
	if invalid, faults := w.srv.Counts(); invalid != 2 || faults != 0 {
		t.Errorf("the hub counted %d invalid messages and %d faults, want 2 and 0: a refused ApplyResult must not reach the rollout", invalid, faults)
	}
}
