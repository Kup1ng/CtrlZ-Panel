package hubview_test

import (
	"context"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubview"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// restarted is the sequence a restart starts at: about the clock in milliseconds, far above any log before it (p7-admin-ops 9.8).
const restarted uint64 = 1_800_000_000_000

// row is a log row as the store reads it: the previous hash in the row, which is what says an entry starts a log. first gives the 32
// zero bytes of the first entry, else the hash of an entry before it.
func row(t *testing.T, e *policyv1.ConfigEntry, first bool) store.LogRow {
	t.Helper()
	e.PrevHash = hash(0x77, 32)
	if first {
		e.PrevHash = hash(0, 32)
	}
	b, err := wire.MarshalEntry(e)
	if err != nil {
		t.Fatal(err)
	}
	// A payload the view cannot decode moves its seq and nothing else, which would make the checks below say nothing.
	if _, err := wire.DecodeEntry(b); err != nil {
		t.Fatal(err)
	}
	return store.LogRow{Seq: e.Seq, Class: "policy", PrevHash: e.PrevHash, Payload: b}
}

// withEndpoints is an entry that puts one Endpoint for each id.
func withEndpoints(seq uint64, ids ...byte) *policyv1.ConfigEntry {
	e := entry(seq, 100)
	for _, id := range ids {
		r := rec(id)
		r.AnalyticsLevel = commonv1.AnalyticsLevel_ANALYTICS_LEVEL_NONE
		r.Base = &policyv1.StackRecord{Profile1Hash: hash(0x11, 32)}
		e.PutEndpoints = append(e.PutEndpoints, r)
	}
	return e
}

func knows(v *hubview.View, id byte) bool {
	_, ok := v.ClientCap(uid(id))
	return ok
}

// A hub that started on an emptied log, or on the empty log a restart with nothing to write left, holds nothing and meets the first
// entry at whatever sequence it has. Any other row above 1 is still a gap.
func TestAViewThatHoldsNothingTakesTheFirstEntryOfALogAtAnySequence(t *testing.T) {
	v := hubview.New()
	st := &fakeStore{rows: []store.LogRow{row(t, withEndpoints(restarted, 0xa), true)}}
	if _, err := v.Catch(context.Background(), st, restarted); err != nil || v.Seq() != restarted || !knows(v, 0xa) {
		// Mutation: the first entry taken only at sequence 1, as before.
		t.Fatalf("the first entry of the new log: seq %d, %v", v.Seq(), err)
	}
	v = hubview.New()
	st = &fakeStore{rows: []store.LogRow{row(t, withEndpoints(restarted, 0xa), false)}}
	if _, err := v.Catch(context.Background(), st, restarted); !errors.Is(err, hubview.ErrGap) || v.Seq() != 0 {
		// Mutation: an empty view takes any first row, so a pruned log is applied from its middle.
		t.Fatalf("a row in the middle of a log: seq %d, %v", v.Seq(), err)
	}
	// The store found no row where the head said there is one.
	if _, err := hubview.New().Catch(context.Background(), &fakeStore{}, 4); !errors.Is(err, hubview.ErrGap) {
		t.Fatalf("a head with no entry: %v", err)
	}
}

// An entry that starts a log is not the next entry of the one the view holds, also when its sequence follows.
func TestAnEntryThatStartsALogIsNotAppliedOnTopOfTheOneHeld(t *testing.T) {
	v := hubview.New()
	st := &fakeStore{rows: []store.LogRow{row(t, withEndpoints(1, 0xa), true), row(t, withEndpoints(2), false)}}
	if _, err := v.Catch(context.Background(), st, 2); err != nil {
		t.Fatal(err)
	}
	st.rows = []store.LogRow{row(t, withEndpoints(3, 0xb), true)}
	if _, err := v.Catch(context.Background(), st, 3); !errors.Is(err, hubview.ErrNewLog) {
		// Mutation: only the sequence is checked, so the new log is applied on top and the old Endpoints stay.
		t.Fatalf("a new log at the next sequence: %v", err)
	}
	if v.Seq() != 2 || !knows(v, 0xa) || knows(v, 0xb) {
		t.Fatalf("the view changed: seq %d", v.Seq())
	}
}

// peeking calls during every read of entries, which is where a load spends its time.
type peeking struct {
	*fakeStore
	during func()
}

func (p peeking) HubLogEntries(ctx context.Context, after, upTo uint64, limit, maxBytes int) ([]store.LogRow, error) {
	p.during()
	return p.fakeStore.HubLogEntries(ctx, after, upTo, limit, maxBytes)
}

// A load by a running hub keeps the old state readable until the new one is whole, and refuses a log that went back. Both tenants'
// Endpoints (here 0xa and 0xc are one's, 0xb the other's) are judged by the old log before and by the new one after.
func TestALoadSwapsInOneStepAndRefusesALogThatWentBack(t *testing.T) {
	ctx := context.Background()
	// Public addresses: these tables are decoded from a row, where the validator of the wire judges them.
	var nodes []*policyv1.NodeEntry
	for n := byte(1); n <= 4; n++ {
		ne := node(n, false)
		ne.DnsIp, ne.ProxyIp = []byte{93, 184, 216, n}, []byte{93, 184, 216, n}
		nodes = append(nodes, ne)
	}
	old := withEndpoints(1, 0xa, 0xc)
	old.PairTable = table(1, nodes, pair(1, 1, 2))
	v := hubview.New()
	if err := v.Load(ctx, &fakeStore{rows: []store.LogRow{row(t, old, true), row(t, withEndpoints(2), false)}}, fakeFiles{}); err != nil {
		t.Fatal(err)
	}

	next := withEndpoints(restarted, 0xa, 0xb)
	next.PairTable = table(1, nodes, pair(1, 1, 2), pair(9, 3, 4))
	next.PutEndpoints[1].PairId = id16(9)
	reads := 0
	st := peeking{fakeStore: &fakeStore{rows: []store.LogRow{row(t, next, true)}}, during: func() {
		reads++
		if _, _, ok := v.Membership(); !ok || v.Seq() != 2 || !knows(v, 0xc) {
			// Mutation: the view is emptied before the read, and every report is refused while it lasts.
			t.Errorf("read %d: the old view is gone while the new one is read (seq %d)", reads, v.Seq())
		}
	}}
	if err := v.Load(ctx, st, fakeFiles{}); err != nil {
		t.Fatal(err)
	}
	if reads == 0 || v.Seq() != restarted || knows(v, 0xc) || !knows(v, 0xb) {
		t.Fatalf("after the load: %d reads, seq %d", reads, v.Seq())
	}
	now := old.CreatedAt
	if !v.AllowedNow(uid(0xa), uid(1)) || v.AllowedNow(uid(0xa), uid(3)) || !v.AllowedNow(uid(0xb), uid(3)) || v.AllowedNow(uid(0xb), uid(1)) {
		t.Fatalf("the two Endpoints are not judged by their own pairs (created %d)", now)
	}

	for name, back := range map[string][]store.LogRow{
		"an older log": {row(t, withEndpoints(1, 0xc), true)},
		"an empty log": nil,
	} {
		if err := v.Load(ctx, &fakeStore{rows: back}, fakeFiles{}); !errors.Is(err, hubview.ErrBehind) {
			// Mutation: no check of the head, so the view and then the nodes go back.
			t.Fatalf("%s: %v", name, err)
		}
		if v.Seq() != restarted || !knows(v, 0xb) || knows(v, 0xc) {
			t.Fatalf("%s changed the view: seq %d", name, v.Seq())
		}
	}
	down := errors.New("database down")
	if err := v.Load(ctx, &fakeStore{readErr: down}, fakeFiles{}); !errors.Is(err, down) || v.Seq() != restarted || !knows(v, 0xb) {
		t.Fatalf("a read that fails changes nothing: %v, seq %d", err, v.Seq())
	}
}

// What the pair rule refuses of the time before a restore is recorded as a loss for a day (p5-analytics 5.4), so the view has to say
// when the log it holds was written anew, also when it never applied the first entry itself.
func TestTheViewKnowsWhenARestoreWroteItsLog(t *testing.T) {
	written := time.Unix(1_800_000_000, 0)
	first := withEndpoints(restarted, 0xa)
	first.CreatedAt = written.Unix()
	second := withEndpoints(restarted+1, 0xb)
	second.CreatedAt = written.Unix() + 60

	v := hubview.New()
	st := &fakeStore{rows: []store.LogRow{row(t, first, true)}}
	if _, err := v.Catch(context.Background(), st, restarted); err != nil {
		t.Fatal(err)
	}
	if at, recent := v.Restarted(written.Add(time.Hour)); !recent || !at.Equal(written) {
		t.Fatalf("after the first entry of the new log: %v %v", at, recent) // Mutation: Apply does not note the restart.
	}
	if _, recent := v.Restarted(written.Add(hubview.PairMemory + time.Second)); recent {
		t.Fatal("a restart more than a day old is not recent") // Mutation: the rule never ends.
	}

	// A panel's own log begins at entry 1 and is no restart.
	v = hubview.New()
	st = &fakeStore{rows: []store.LogRow{row(t, withEndpoints(1, 0xa), true)}}
	if _, err := v.Catch(context.Background(), st, 1); err != nil {
		t.Fatal(err)
	}
	if _, recent := v.Restarted(time.Unix(200, 0)); recent {
		t.Fatal("a new panel's first log") // Mutation: any first entry is taken for a restart.
	}

	// The restart writes its entries and a snapshot together: a view loaded from the snapshot applies none of them.
	snap := &signv1.Snapshot{Seq: second.Seq, EntryHash: hash(1, 32)}
	b, err := proto.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	ref := hash(9, 32)
	st = &fakeStore{
		snaps: []store.SnapshotRow{{Seq: snap.Seq, EntryHash: snap.EntryHash, StoreRef: hex.EncodeToString(ref)}},
		rows:  []store.LogRow{row(t, first, true), row(t, second, false)},
	}
	files := fakeFiles{hex.EncodeToString(ref): b}
	v = hubview.New()
	if err := v.Load(context.Background(), st, files); err != nil {
		t.Fatal(err)
	}
	if at, recent := v.Restarted(written.Add(time.Hour)); v.Seq() != second.Seq || !recent || !at.Equal(written) {
		t.Fatalf("loaded from the snapshot: seq %d, %v %v", v.Seq(), at, recent) // Mutation: the oldest entry is not read.
	}

	// Pruning takes the first entry; what this hub saw of it stays.
	st.rows = st.rows[1:]
	if err := v.Load(context.Background(), st, files); err != nil {
		t.Fatal(err)
	}
	if at, recent := v.Restarted(written.Add(time.Hour)); !recent || !at.Equal(written) {
		t.Fatalf("after the first entry was pruned: %v %v", at, recent) // Mutation: a load without it forgets the restart.
	}
}
