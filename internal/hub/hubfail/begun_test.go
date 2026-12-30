package hubfail_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubfail"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubsign"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubview"
)

// A hub that starts on a log emptied by a restore has an empty view until the compiler has written the new one. The loop does not
// tick before that: a start event on the empty view would keep an empty last_table, and row F0 would then withdraw every primary
// when the membership arrives.
func TestTheLoopDoesNothingBeforeTheViewHoldsTheLog(t *testing.T) {
	w := newWorld(t)
	w.settled() // a restored panel brings pair_event_state with it: last_table is the membership before the restore
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	begun := false
	view := hubview.New()
	loop := hubfail.New(hubfail.Config{
		Store: w.db, View: view, Beats: w.beats, Lease: w.lease, Signer: hubsign.New(priv), Alert: w.alerts.raise, Resolve: w.alerts.resolve,
		Now: w.clk.Now, Begun: func() bool { return begun },
	})
	loop.SetSender(w.str)
	for i := 0; i < 3; i++ {
		loop.Tick(t.Context())
		w.clk.add(hubfail.TickEvery)
	}
	if w.db.commits != 0 || w.db.ver() != 5 || w.str.count() != 0 || loop.Started() {
		// Mutation: the gate is missing, or it stops only the commit and lets the start count.
		t.Fatalf("commits %d, version %d, sends %d, started %v", w.db.commits, w.db.ver(), w.str.count(), loop.Started())
	}
	if _, known := loop.Point(9); known {
		t.Fatal("a release point is known before the log: GetHead would say the log is empty")
	}

	view.Apply(&policyv1.ConfigEntry{Seq: 1_800_000_000_000, Class: commonv1.EntryClass_ENTRY_CLASS_POLICY, CreatedAt: w.clk.Now().Unix(), PairTable: membership()})
	begun = true
	loop.Tick(t.Context())
	if w.db.commits != 1 || !loop.Started() {
		t.Fatalf("after the log: commits %d, started %v", w.db.commits, loop.Started())
	}
	last := &policyv1.PairTable{}
	if err := proto.Unmarshal(w.db.last, last); err != nil || len(last.Nodes) != 2 {
		t.Fatalf("last_table holds %d nodes: %v", len(last.Nodes), err)
	}
	if w.db.node(nodeA).Withdrawn || w.db.node(nodeB).Withdrawn {
		t.Fatal("a primary was withdrawn by the first event")
	}
}
