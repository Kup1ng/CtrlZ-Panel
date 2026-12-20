package hubtel

import (
	"testing"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// TestANodeAheadOfTheLogRaisesOnceAndEndsWhenItIsNot (p7-admin-ops 9.8): a Heartbeat whose applied_seq is above the head of the log raises
// node_ahead_of_log, critical, once for the node and with the node as its key; a node that is not ahead raises nothing; the first Heartbeat that is not
// ahead any more ends it once; and while no head is known (an empty log that waits for its restart) nobody is judged. A node is only reported: nothing here
// changes what it is sent.
func TestANodeAheadOfTheLogRaisesOnceAndEndsWhenItIsNot(t *testing.T) {
	w := newWorld(t)
	head, known := uint64(100), true
	w.tel.cfg.Head = func() (uint64, bool) { return head, known }
	n, other := id(1), id(2)
	offer := func(node [16]byte, seq uint64) {
		w.tel.Offer(node, &hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: hb(w, func(b *hubv1.Heartbeat) { b.AppliedSeq = seq })}})
	}
	drain := func() (raises, resolves []alertReq) {
		for {
			select {
			case a := <-w.tel.alerts:
				// Other kinds are ended once at the first Heartbeat of a node (p4b_test.go counts those); this test is about this kind.
				if a.kind != store.HubAlertNodeAheadOfLog {
					continue
				}
				if a.resolve {
					resolves = append(resolves, a)
				} else {
					raises = append(raises, a)
				}
			default:
				return
			}
		}
	}

	offer(other, 100) // at the head, not above it
	if r, _ := drain(); len(r) != 0 {
		t.Fatalf("a node at the head raised %v", r)
	}
	offer(n, 101)
	offer(n, 5000)
	r, _ := drain()
	if len(r) != 1 || r[0].severity != "critical" || r[0].kind != store.HubAlertNodeAheadOfLog || r[0].params["key"] != n.String() || r[0].params["node_id"] != n.String() {
		t.Fatalf("one critical alert for the node: raises %v", r)
	}
	if r[0].params["applied_seq"] != "101" || r[0].params["head"] != "100" {
		t.Fatalf("the alert names the sequences it was raised at: %v", r[0].params)
	}
	offer(n, 100)
	offer(n, 99)
	r, e := drain()
	if len(r) != 0 || len(e) != 1 || e[0].key != n.String() {
		t.Fatalf("the Heartbeat that is not ahead ends it once: raises %v resolves %v", r, e)
	}

	known = false // the log is empty: nothing is a head to be above
	offer(n, 1<<40)
	if r, _ := drain(); len(r) != 0 {
		t.Fatalf("a node was judged with no head known: %v", r)
	}
}

// TestNoHeadNoJudgement: a Telemetry built with no Head judges nobody, as the hubs of the tests and of a build without the log do.
func TestNoHeadNoJudgement(t *testing.T) {
	w := newWorld(t)
	n := id(3)
	w.tel.Offer(n, &hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: hb(w, func(b *hubv1.Heartbeat) { b.AppliedSeq = 1 << 40 })}})
	for {
		select {
		case a := <-w.tel.alerts:
			if a.kind == store.HubAlertNodeAheadOfLog {
				t.Fatalf("an alert with no head: %v", a)
			}
		default:
			return
		}
	}
}
