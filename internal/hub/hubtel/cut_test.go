package hubtel

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The judgement of p4-nodes 7.6a against a fake store: which report reaches the store and when a cut is over. What the store then writes,
// and that a real alert opens and closes, is internal/store's hubcut_test.go with Postgres.

type cutCall struct{ node, endpoint uuid.UUID }

func (f *fakeStore) HubCutReport(_ context.Context, node, endpoint uuid.UUID, _ uint64, _ string) (store.HubCutOutcome, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.cutErr != nil {
		return store.HubCutUnknown, f.cutErr
	}
	f.cutReports = append(f.cutReports, cutCall{node, endpoint})
	return store.HubCutOpened, nil
}

func (f *fakeStore) HubCutRows(context.Context) ([]store.HubCutRow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.cutErr != nil {
		return nil, f.cutErr
	}
	return append([]store.HubCutRow(nil), f.cutRows...), nil
}

func (f *fakeStore) HubCutAlertsClose(context.Context) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cutSweeps = append(f.cutSweeps, len(f.cutClosed))
	return 0, nil
}

// HubCutClose takes the row away, as the store does, so a later pass does not see it again.
func (f *fakeStore) HubCutClose(_ context.Context, node, endpoint uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cutClosed = append(f.cutClosed, cutCall{node, endpoint})
	for i, r := range f.cutRows {
		if r.Node == node && r.Endpoint == endpoint {
			f.cutRows = append(f.cutRows[:i], f.cutRows[i+1:]...)
			break
		}
	}
	return nil
}

func cutReport(seq uint64, item []byte) *hubv1.NodeMessage {
	return &hubv1.NodeMessage{Body: &hubv1.NodeMessage_QuarantineReport{QuarantineReport: &hubv1.QuarantineReport{
		Seq: seq, Scope: hubv1.Scope_SCOPE_RECORD, Item: item, Reason: "bad_section", Section: "policy_cut",
	}}}
}

// listen lets d pass in steps of CutEvery, with a Heartbeat of each node and one pass a step, as quarLoop would.
func listen(w *world, d time.Duration, nodes ...uuid.UUID) {
	for end := w.clk.now().Add(d); w.clk.now().Before(end); {
		w.clk.add(CutEvery)
		for _, n := range nodes {
			w.tr.Take(n, hb(w, nil))
		}
		w.tel.CutPass(context.Background())
	}
}

func TestCutReportReachesTheStoreForAnEndpointOfTheNodesPairOnly(t *testing.T) {
	w := newWorld(t)
	n1, n2 := id(1), id(2)
	epA, epB := id(10), id(11) // of two accounts
	w.dir.pair[epA], w.dir.pair[epB] = []uuid.UUID{n1, n2}, []uuid.UUID{n2}

	w.tel.Offer(n1, cutReport(1, epA[:]))
	w.tel.Offer(n1, cutReport(1, epB[:]))   // not on n1's pair
	w.tel.Offer(n1, cutReport(1, epA[:15])) // no Endpoint id
	unknown := id(99)
	w.tel.Offer(n1, cutReport(1, unknown[:]))
	w.tel.Offer(n2, cutReport(1, epA[:]))
	drainQuar(w)

	// Catches: the pair rule left out (a taken node raising alerts about any Endpoint), and one node's report not being enough.
	want := []cutCall{{n1, epA}, {n2, epA}}
	if len(w.fs.cutReports) != len(want) || w.fs.cutReports[0] != want[0] || w.fs.cutReports[1] != want[1] {
		t.Fatalf("reports at the store: %v, want %v", w.fs.cutReports, want)
	}
	if got := w.tel.Stats()["drop_cut_foreign"]; got != 3 {
		t.Fatalf("foreign drops %d, want 3", got)
	}
	// Catches: a cut falling through to the generic rows, which would raise the two-node alert that names no Endpoint.
	if len(w.fs.quar) != 0 || len(w.tel.alerts) != 0 {
		t.Fatalf("a cut report made a generic row (%d) or an alert (%d)", len(w.fs.quar), len(w.tel.alerts))
	}
}

func TestOnlyAPolicyCutOfScopeRecordIsACut(t *testing.T) {
	w := newWorld(t)
	n, ep := id(1), id(10)
	w.dir.pair[ep] = []uuid.UUID{n}
	other := cutReport(1, ep[:])
	other.GetQuarantineReport().Section = "endpoints"
	blob := cutReport(2, ep[:])
	blob.GetQuarantineReport().Scope = hubv1.Scope_SCOPE_BLOB
	w.tel.Offer(n, other)
	w.tel.Offer(n, blob)
	drainQuar(w)
	// Catches: any 16-byte item taken for a cut Endpoint.
	if len(w.fs.cutReports) != 0 || len(w.fs.quar) != 2 {
		t.Fatalf("cut reports %v, generic rows %d; want none and 2", w.fs.cutReports, len(w.fs.quar))
	}
}

func TestCutReportsStayUnderTheHourlyCapOfTheNode(t *testing.T) {
	w := newWorld(t)
	n := id(1)
	for i := 0; i < QuarantinePerHour+3; i++ {
		ep := uuid.UUID{1, byte(i)}
		w.dir.pair[ep] = []uuid.UUID{n}
		w.tel.Offer(n, cutReport(1, ep[:]))
	}
	drainQuar(w)
	// Catches: the cut path queued ahead of the cap, which would let a node write and alert as fast as it speaks.
	if len(w.fs.cutReports) != QuarantinePerHour || w.tel.Stats()["drop_quarantine_cap"] != 3 {
		t.Fatalf("reports %d, capped %d", len(w.fs.cutReports), w.tel.Stats()["drop_quarantine_cap"])
	}
}

func TestCutEndsByAgeOnlyWhileTheNodeWasThereToRepeatIt(t *testing.T) {
	n, ep := id(1), id(10)
	quietFor := func(q time.Duration) *world {
		w := newWorld(t)
		w.dir.pair[ep] = []uuid.UUID{n}
		w.fs.cutRows = []store.HubCutRow{{Node: n, Endpoint: ep, Quiet: q}}
		return w
	}

	// A node the hub does not hear: its silence says nothing. Catches: the age of the row alone ending the alert.
	w := quietFor(24 * time.Hour)
	listen(w, 3*time.Hour)
	if len(w.fs.cutClosed) != 0 {
		t.Fatal("a cut of a node that was not heard was closed")
	}

	// Heard for less than one round of repeats and the margin, nothing ends; then it does. Catches: a hub that has just started closing
	// every cut it finds.
	w = quietFor(3 * time.Hour)
	listen(w, CutRepeat+CutHeardMargin, n) // the first Heartbeat comes after one step, so this is one step short of the span
	if len(w.fs.cutClosed) != 0 {
		t.Fatal("closed before the node was heard long enough")
	}
	listen(w, CutEvery, n)
	if len(w.fs.cutClosed) != 1 || w.tel.Stats()["closed_cuts"] != 1 {
		t.Fatalf("closes %v", w.fs.cutClosed)
	}

	// A cut told within the window stands. Catches: the quiet bound left out.
	w = quietFor(CutRepeat + CutQuietSlack)
	listen(w, 3*time.Hour, n)
	if len(w.fs.cutClosed) != 0 {
		t.Fatal("a cut reported inside the window was closed")
	}

	// A gap in the Heartbeats starts the count again. Catches: the first sight of a node never forgotten.
	w = quietFor(24 * time.Hour)
	listen(w, time.Hour, n)
	listen(w, 5*time.Minute)
	listen(w, time.Hour, n)
	if len(w.fs.cutClosed) != 0 {
		t.Fatal("closed although the node was away in between")
	}
}

func TestCutWindowGrowsWithTheRoundsANodeNeeds(t *testing.T) {
	w := newWorld(t)
	n := id(1)
	// 21 cuts need two rounds of at most 20 repeats, so each may be quiet for two hours and more without being healed.
	for i := 0; i < CutsPerRepeat+1; i++ {
		ep := uuid.UUID{2, byte(i)}
		w.dir.pair[ep] = []uuid.UUID{n}
		w.fs.cutRows = append(w.fs.cutRows, store.HubCutRow{Node: n, Endpoint: ep, Quiet: 3 * time.Hour})
	}
	// Catches: the rotation of the node's budget ignored, which would close cuts that stand.
	listen(w, 4*time.Hour, n)
	if len(w.fs.cutClosed) != 0 {
		t.Fatalf("closed %d of 21 cuts inside their window", len(w.fs.cutClosed))
	}
	// One of them is deleted: twenty are left, one round, and three hours of quiet is now past it.
	w.fs.cutRows[0].Gone = true
	listen(w, CutEvery, n)
	listen(w, CutEvery, n)
	if len(w.fs.cutClosed) != CutsPerRepeat+1 {
		t.Fatalf("closed %d, want all %d once twenty are left", len(w.fs.cutClosed), CutsPerRepeat+1)
	}
}

func TestCutEndsAtOnceForWhatTheNodeNoLongerServes(t *testing.T) {
	w := newWorld(t)
	n := id(1)
	gone, moved, stays := id(10), id(11), id(12)
	w.dir.pair[stays] = []uuid.UUID{n}
	w.dir.pair[moved] = []uuid.UUID{id(2)}
	w.fs.cutRows = []store.HubCutRow{{Node: n, Endpoint: gone, Gone: true}, {Node: n, Endpoint: moved}, {Node: n, Endpoint: stays}}
	ready := false
	w.tel.cfg.Ready = func() bool { return ready }

	// Before the hub's view holds a membership only the deleted one is over. Catches: an empty view read as "every Endpoint moved".
	w.tel.CutPass(context.Background())
	if len(w.fs.cutClosed) != 1 || w.fs.cutClosed[0] != (cutCall{n, gone}) {
		t.Fatalf("closes before the view is there: %v", w.fs.cutClosed)
	}
	ready = true
	w.tel.CutPass(context.Background())
	if len(w.fs.cutClosed) != 2 || w.fs.cutClosed[1] != (cutCall{n, moved}) {
		t.Fatalf("closes: %v, want the moved Endpoint and not the one that stays", w.fs.cutClosed)
	}
}

func TestACutReportThatComesBeforeTheViewIsJudgedWhenTheViewIsThere(t *testing.T) {
	w := newWorld(t)
	n := id(1)
	epA, epB := id(10), id(11) // of two accounts
	ready := false
	w.tel.cfg.Ready = func() bool { return ready }

	// The view is empty, so it calls both Endpoints foreign. Catches: a report judged by it and lost.
	w.tel.Offer(n, cutReport(1, epA[:]))
	w.tel.Offer(n, cutReport(2, epA[:]))
	w.tel.Offer(n, cutReport(1, epB[:]))
	drainQuar(w)
	w.tel.CutPass(context.Background())
	if len(w.fs.cutReports) != 0 || w.tel.Stats()["drop_cut_foreign"] != 0 {
		t.Fatalf("before the view: at the store %v, foreign %d", w.fs.cutReports, w.tel.Stats()["drop_cut_foreign"])
	}

	// The view arrives, with one of the two on the node's pair. Catches: what was held never judged, judged past the pair rule, or held
	// once for each repeat.
	w.dir.pair[epA] = []uuid.UUID{n}
	ready = true
	w.tel.CutPass(context.Background())
	if len(w.fs.cutReports) != 1 || w.fs.cutReports[0] != (cutCall{n, epA}) || w.tel.Stats()["drop_cut_foreign"] != 1 {
		t.Fatalf("with the view: at the store %v, foreign %d", w.fs.cutReports, w.tel.Stats()["drop_cut_foreign"])
	}

	// Catches: the list not emptied, which would write every held report again at each pass.
	w.tel.CutPass(context.Background())
	if len(w.fs.cutReports) != 1 || w.tel.Stats()["drop_cut_foreign"] != 1 {
		t.Fatalf("judged again: %v", w.fs.cutReports)
	}
}

func TestReportsThatWaitForTheViewAreBoundedForEachNode(t *testing.T) {
	w := newWorld(t)
	n, other := id(1), id(2)
	ready := false
	w.tel.cfg.Ready = func() bool { return ready }
	offer := func(node uuid.UUID, i int) {
		ep := uuid.UUID{3, byte(i)}
		w.dir.pair[ep] = []uuid.UUID{n, other}
		w.tel.Offer(node, cutReport(1, ep[:]))
		drainQuar(w)
	}
	for i := 0; i < QuarantinePerHour; i++ {
		offer(n, i)
	}
	// The next hour, so that the cap on reports lets more through: a repeat still finds its place, a further Endpoint has none, and the
	// bound is of one node only.
	w.clk.add(time.Hour)
	offer(n, 0)
	offer(n, QuarantinePerHour)
	offer(other, QuarantinePerHour+1)
	ready = true
	w.tel.CutPass(context.Background())
	// Catches: no bound, a bound that refuses repeats, and one bound for all nodes together.
	if got := w.tel.Stats()["drop_cut_held_full"]; got != 1 || len(w.fs.cutReports) != QuarantinePerHour+1 {
		t.Fatalf("not held %d, at the store %d, want 1 and %d", got, len(w.fs.cutReports), QuarantinePerHour+1)
	}
}

func TestEveryPassEndsTheAlertsThatNoRowBearsOut(t *testing.T) {
	w := newWorld(t)
	w.tel.CutPass(context.Background())
	// Catches: the call skipped when no cut is open, which is the case after a restore.
	if len(w.fs.cutSweeps) != 1 {
		t.Fatalf("calls with no open cut: %v", w.fs.cutSweeps)
	}
	n := id(1)
	w.fs.cutRows = []store.HubCutRow{{Node: n, Endpoint: id(10), Gone: true}, {Node: n, Endpoint: id(11), Gone: true}}
	w.tel.CutPass(context.Background())
	// Catches: the call ahead of the closes, which would leave each alert for one more pass.
	if len(w.fs.cutSweeps) != 2 || w.fs.cutSweeps[1] != 2 {
		t.Fatalf("closes done when the alerts were ended: %v", w.fs.cutSweeps)
	}
}

func TestCutStoreFailuresAreCountedAndTriedAgain(t *testing.T) {
	w := newWorld(t)
	n, ep := id(1), id(10)
	w.dir.pair[ep] = []uuid.UUID{n}
	w.fs.cutErr = errors.New("database down")
	w.tel.Offer(n, cutReport(1, ep[:]))
	drainQuar(w)
	w.fs.cutRows = []store.HubCutRow{{Node: n, Endpoint: ep, Gone: true}}
	w.tel.CutPass(context.Background())
	// Catches: a failed write passing as a written one, and a failed read ending cuts.
	st := w.tel.Stats()
	if st["drop_cut_write"] != 1 || st["wrote_cuts"] != 0 || len(w.fs.cutClosed) != 0 {
		t.Fatalf("with the database down: %v, closes %v", st, w.fs.cutClosed)
	}
	w.fs.cutErr = nil
	w.tel.CutPass(context.Background())
	if len(w.fs.cutClosed) != 1 {
		t.Fatal("the cut was not closed once the database was back")
	}
}
