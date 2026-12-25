package hubingest

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/policy"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The daily log ceiling of the plan (5.6).

var capsDay = time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC).Unix() / dayLen

// chargeAll charges rows of cost until one is refused and returns the cost accepted.
func chargeAll(c *caps, node, tenant uuid.UUID, ceiling, cost uint32, udp, low bool) (accepted uint32) {
	for {
		if _, refused := logChargeAt(c, node, tenant, capsDay, ceiling, cost, udp, low); refused {
			return accepted
		}
		accepted += cost
	}
}

func marksOf(c *caps) map[cutKey]bool {
	out := map[cutKey]bool{}
	for _, k := range c.takeCuts(MaxPendingCuts) {
		out[k] = true
	}
	return out
}

// Mutations: one ceiling for every account (B stops at A's number, or A goes on to B's); a mark without the tenant or the day.
func TestTwoAccountsAreEachCutAtTheirOwnPlanNumber(t *testing.T) {
	c := newCaps(time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC))
	n, a, b := id(1), id(0xa), id(0xb)
	if got := chargeAll(c, n, a, 3_000, 1_000, false, false); got != 3_000 {
		t.Fatalf("A was accepted %d, want its plan's 3000", got)
	}
	if got := chargeAll(c, n, b, 5_000, 1_000, false, false); got != 5_000 {
		t.Fatalf("B was accepted %d, want its plan's 5000", got)
	}
	m := marksOf(c)
	if len(m) != 2 || !m[cutKey{a, capsDay, cutPlan}] || !m[cutKey{b, capsDay, cutPlan}] {
		t.Fatalf("marks %v, want one plan mark for each account", m)
	}
}

// Mutations: the ceiling cached in the slot at the first row of the day (the raise has no effect); a change of ceiling that zeroes the slot
// (the lowered plan accepts a row, or the raised one accepts 4000 more and not 2000).
func TestAChangeOfPlanDuringTheDayActsOnTheNextRow(t *testing.T) {
	c := newCaps(time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC))
	n, a := id(1), id(0xa)
	if got := chargeAll(c, n, a, 2_000, 1_000, false, false); got != 2_000 {
		t.Fatalf("accepted %d under a plan of 2000", got)
	}
	if got := chargeAll(c, n, a, 4_000, 1_000, false, false); got != 2_000 {
		t.Fatalf("the raised plan gave %d more, want 2000: the day keeps what it spent", got)
	}
	if _, refused := logChargeAt(c, n, a, capsDay, 1_000, 1_000, false, false); !refused {
		t.Fatal("a plan lowered below what the day spent still takes rows")
	}
	if got := c.peek(n, a, capsDay).log; got != 4_000 {
		t.Fatalf("the slot holds %d, want 4000", got)
	}
}

// Mutations: a plain tenth of the plan while the disk is low (60,000,000 gives 6,000,000); the constant alone (a plan of 1,000 gets
// 300,000, above its own number); the udp half taken before the minimum (150,000 becomes 300,000); "plan" reported for a row only the
// disk refused, or "disk" for one the plan refused anyway.
func TestWhileTheDiskIsLowTheCeilingIsTheSmallerOfATenthAndLowDiskLogCost(t *testing.T) {
	for _, tc := range []struct{ plan, want uint32 }{{60_000_000, 300_000}, {3_000_000, 300_000}, {1_000, 100}} {
		for _, udp := range []bool{false, true} {
			c := newCaps(time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC))
			n, a := id(1), id(0xa)
			want := tc.want
			if udp {
				want /= 2
			}
			if got := chargeAll(c, n, a, tc.plan, tc.want/10, udp, true); got != want {
				t.Errorf("plan %d, udp %v: accepted %d while the disk is low, want %d", tc.plan, udp, got, want)
			}
			if m := marksOf(c); len(m) != 1 || !m[cutKey{a, capsDay, cutDisk}] {
				t.Errorf("plan %d, udp %v: marks %v, want the disk's", tc.plan, udp, m)
			}
		}
	}
	c := newCaps(time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC))
	n, a := id(1), id(0xa)
	chargeAll(c, n, a, 1_000, 1_000, false, false)
	marksOf(c)
	if _, refused := logChargeAt(c, n, a, capsDay, 1_000, 1, false, true); !refused {
		t.Fatal("a row past the plan taken while the disk is low")
	}
	if m := marksOf(c); len(m) != 1 || !m[cutKey{a, capsDay, cutPlan}] {
		t.Fatalf("marks %v: the plan refused it, the disk is not the only reason", m)
	}
}

// Mutations: zero read as "no ceiling"; a mark for a plan that keeps no log, which would tell its owner a day was cut.
func TestAPlanThatKeepsNoLogRefusesEveryRowAndMarksNothing(t *testing.T) {
	c := newCaps(time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC))
	for _, low := range []bool{false, true} {
		if _, refused := logChargeAt(c, id(1), id(0xa), capsDay, 0, 1, false, low); !refused {
			t.Fatalf("low %v: a row taken under a plan of zero", low)
		}
	}
	if m := marksOf(c); len(m) != 0 {
		t.Fatalf("marks %v", m)
	}
}

// Mutations: an unbounded pending set; a mark doubled when the same day is refused again.
func TestThePendingMarksAreBoundedAndKeptOnce(t *testing.T) {
	c := newCaps(time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC))
	d := newCapsDelta()
	for i := 0; i < MaxPendingCuts+10; i++ {
		d.cuts[cutKey{uuid.UUID{byte(i), byte(i >> 8), byte(i >> 16), 1}, capsDay, cutPlan}] = struct{}{}
	}
	c.apply(d)
	c.apply(d)
	if got := len(c.takeCuts(MaxPendingCuts * 2)); got != MaxPendingCuts {
		t.Fatalf("%d marks pending, want the bound %d", got, MaxPendingCuts)
	}
}

// planWorld is the fixture with both accounts active and each on its own ceiling, set in rows of the fixture's cost.
func planWorld(t *testing.T) (w *world, cost uint32, set func(a, b uint32)) {
	t.Helper()
	w = newWorld(t, nil)
	cost, set = plansOf(t, w)
	return w, cost, set
}

// plansOf makes both accounts of a world active and returns the cost of the fixture's row and the setter of their ceilings.
func plansOf(t *testing.T, w *world) (cost uint32, set func(a, b uint32)) {
	t.Helper()
	cost = uint32(wire.LogRowCost(w.row(epA, ago(w, time.Minute), nil)))
	set = func(a, b uint32) {
		t.Helper()
		w.maps.mu.Lock()
		w.maps.m = NewMaps(w.clk.now(), map[uuid.UUID]uuid.UUID{epA: tenA, epB: tenB},
			map[uuid.UUID]TenantInfo{
				tenA: {Status: "active", RawRetentionDay: 7, AggMonths: 12, LogRowsPerDay: a},
				tenB: {Status: "active", RawRetentionDay: 7, AggMonths: 12, LogRowsPerDay: b},
			}, map[uuid.UUID]string{node1: "active", node2: "active"}, nil)
		w.maps.mu.Unlock()
		if err := w.in.cfg.Maps.Refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	return cost, set
}

var planBatch uint64

// logs sends n rows of an Endpoint through the intake and the writer.
func (w *world) logs(ep uuid.UUID, n int) {
	w.t.Helper()
	rows := make([]*telemetryv1.LogRow, n)
	for i := range rows {
		rows[i] = w.row(ep, ago(w, time.Minute), nil)
	}
	planBatch++
	if a := w.sendLogs(node1, w.logBatch(planBatch, rows...)); !a.Durable {
		w.t.Fatalf("ack %+v", a)
	}
	w.step(streamLogs)
}

func (w *world) storedOf(tenant uuid.UUID) (n int) {
	for _, r := range w.sink.raws() {
		if r.tenant == tenant {
			n++
		}
	}
	return n
}

// Two accounts on different plans through the whole path: the maps, the judge, the writer, and the state loop that writes the marks; then
// a change of plan during the day. Mutations: the writer judging by a fixed number; the change not reaching the judge without a restart;
// the state loop writing no marks, or a mark for the wrong account; a refused log row taking its counters with it.
func TestTwoAccountsOnTheirPlansThroughTheWriterAndAChangeDuringTheDay(t *testing.T) {
	w, cost, set := planWorld(t)
	set(2*cost, 3*cost)
	w.logs(epA, 5)
	w.logs(epB, 5)
	if a, b := w.storedOf(tenA), w.storedOf(tenB); a != 2 || b != 3 {
		t.Fatalf("stored A %d and B %d, want 2 and 3", a, b)
	}
	w.in.stateOnce(context.Background())
	day := time.Unix(w.clk.now().Unix()/dayLen*dayLen, 0).UTC()
	got := map[store.HubLogCut]bool{}
	for _, c := range w.db.cuts {
		got[c] = true
	}
	if len(w.db.cuts) != 2 || !got[store.HubLogCut{Tenant: tenA, Day: day, Reason: cutPlan}] || !got[store.HubLogCut{Tenant: tenB, Day: day, Reason: cutPlan}] {
		t.Fatalf("cuts %+v", w.db.cuts)
	}

	set(5*cost, 3*cost) // A's plan is raised during the day
	w.logs(epA, 5)
	w.logs(epB, 2)
	if a, b := w.storedOf(tenA), w.storedOf(tenB); a != 5 || b != 3 {
		t.Fatalf("after A's raise stored A %d and B %d, want 5 and 3", a, b)
	}
	set(cost, 3*cost) // and lowered below what the day already holds
	w.logs(epA, 2)
	if a := w.storedOf(tenA); a != 5 {
		t.Fatalf("after A's cut stored %d, want 5", a)
	}

	// The counters of both are whole: the ceiling is for log rows only.
	start := (w.clk.now().Unix() - 900) / 300 * 300
	w.sendCounters(node1, w.counterBatch(1, start, 300, counterRows(epA)))
	w.sendCounters(node1, w.counterBatch(2, start, 300, counterRows(epB)))
	w.step(streamCounters)
	if n := len(w.sink.counts()); n != 4 {
		t.Fatalf("%d counter rows stored, want the 2 of each account", n)
	}
}

// The disk guard through the writer: below 20 percent free both accounts are held to the low number, the marks say disk, and counters stay.
// Mutation: the writer's judge ignoring the low state, or the mark saying plan.
func TestALowDiskCutsBothAccountsAndSaysSo(t *testing.T) {
	w, cost, set := planWorld(t)
	set(40*cost, 60*cost)
	w.sink.mu.Lock()
	w.sink.pct = 15
	w.sink.mu.Unlock()
	w.in.stateOnce(context.Background()) // reads the disk
	w.logs(epA, 8)
	w.logs(epB, 8)
	if a, b := w.storedOf(tenA), w.storedOf(tenB); a != 4 || b != 6 {
		t.Fatalf("stored A %d and B %d while the disk is low, want the tenth of each plan, 4 and 6", a, b)
	}
	w.in.stateOnce(context.Background())
	if len(w.db.cuts) != 2 || w.db.cuts[0].Reason != cutDisk || w.db.cuts[1].Reason != cutDisk {
		t.Fatalf("cuts %+v, want two of the disk", w.db.cuts)
	}
}

// Mutations: marks dropped when Postgres does not answer; the sweep run at every look, or not again the next day, or given up after a
// batch that filled its limit.
func TestCutMarksWaitForPostgresAndTheSweepRunsOnceADay(t *testing.T) {
	w, cost, set := planWorld(t)
	set(cost, cost)
	w.logs(epA, 2)
	w.db.mu.Lock()
	w.db.fail = errors.New("away")
	w.db.mu.Unlock()
	w.in.stateOnce(context.Background())
	if w.in.Stats()["cuts_write_failed"] != 1 || len(w.db.cuts) != 0 {
		t.Fatalf("cuts %+v, stats %v", w.db.cuts, w.in.Stats())
	}
	w.db.mu.Lock()
	w.db.fail, w.db.swept = nil, []int{cutsSweepBatch}
	w.db.mu.Unlock()
	w.in.stateOnce(context.Background())
	if len(w.db.cuts) != 1 || w.db.cuts[0].Tenant != tenA {
		t.Fatalf("cuts %+v after Postgres came back", w.db.cuts)
	}
	w.in.stateOnce(context.Background())
	w.in.stateOnce(context.Background())
	if len(w.db.sweeps) != 2 {
		t.Fatalf("%d sweeps on one day, want 2: a full batch goes on, then the day is done", len(w.db.sweeps))
	}
	w.clk.add(24 * time.Hour)
	w.in.stateOnce(context.Background())
	if len(w.db.sweeps) != 3 {
		t.Fatalf("%d sweeps, want one more on the next day", len(w.db.sweeps))
	}
}

// ownRow is a row of an Endpoint that only its account could have asked: a client label, a source and answer network and a rule of its
// own, all set from n. i tells the rows of one call apart and udp puts the row on plain DNS.
func (w *world) ownRow(ep uuid.UUID, n int, udp bool) *telemetryv1.LogRow {
	return w.row(ep, ago(w, time.Minute), func(r *telemetryv1.LogRow) {
		client := uuid.UUID{0xc1, byte(n), byte(n >> 8), 1}
		r.ClientId = client[:]
		r.SourceAsn, r.AnswerCountry, r.Asn = uint32(64_000+n), "US", uint32(65_000+n)
		rule := policy.Ref{Kind: policy.RefRule, ID: [16]byte{0xee, byte(n), byte(n >> 8), 1}}
		r.DecisionStage, r.DecisionRef = commonv1.Stage_STAGE_RULE, []byte(wire.FormatDecisionRef(rule))
		if udp {
			r.Protocol = commonv1.Protocol_PROTOCOL_UDP
		}
	})
}

// The split budget of the rollups (5.6): past it a row is marked for the views, and nothing of the raw row changes.
//
// Mutations: no mark (every row of a day adds keys of its own to the rollups for 90 days); the budget counted in rows of the piece and
// not in the key's cost, so a second batch starts again; one budget for both accounts (B is marked by A's rows); a udp row given the
// whole budget; udp rows past their half still charging the split count, or the split read from the log count of the ceiling, which udp
// fills far past the budget (the DoH rows after the udp flood lose their split and their names); the mark written over the client of the
// raw row, which would take it from the Activity Log.
func TestRowsPastTheSplitBudgetAreMarkedForTheRollupsAndKeptWholeInTheRawLog(t *testing.T) {
	w, cost, set := planWorld(t)
	set(1_000*cost, 1_000*cost)
	if got := uint32(wire.LogRowCost(w.ownRow(epA, 1, false))); got != cost {
		t.Fatalf("a row costs %d here, not %d", got, cost)
	}
	w.in.caps.split = 4 * cost
	send := func(rows ...*telemetryv1.LogRow) {
		t.Helper()
		planBatch++
		if a := w.sendLogs(node1, w.logBatch(planBatch, rows...)); !a.Durable {
			t.Fatalf("ack %+v", a)
		}
		w.step(streamLogs)
	}
	send(w.ownRow(epA, 1, false), w.ownRow(epA, 2, false), w.ownRow(epA, 3, false))
	send(w.ownRow(epA, 4, false), w.ownRow(epA, 5, false), w.ownRow(epA, 6, false))
	// B is under its budget: two rows, then a udp row that is past half of it and so spends nothing of it, then two more that still fit and
	// one past the whole.
	send(w.ownRow(epB, 11, false), w.ownRow(epB, 12, false), w.ownRow(epB, 13, true), w.ownRow(epB, 14, false), w.ownRow(epB, 15, false),
		w.ownRow(epB, 16, false))
	marked := map[uuid.UUID][]bool{}
	for _, r := range w.sink.raws() {
		if r.client == uuid.Nil || r.sourceASN == 0 || r.asn == 0 || r.decisionRef == "" {
			t.Fatalf("a raw row lost part of its split: %+v", r)
		}
		marked[r.tenant] = append(marked[r.tenant], r.inDomains == rowNoSplit)
	}
	want := map[uuid.UUID][]bool{
		tenA: {false, false, false, false, true, true},
		tenB: {false, false, true, false, false, true},
	}
	for _, tenant := range []uuid.UUID{tenA, tenB} {
		if !slices.Equal(marked[tenant], want[tenant]) {
			t.Errorf("tenant %v: marked %v, want %v", tenant, marked[tenant], want[tenant])
		}
	}

	// Far more udp rows than the whole budget, as a spoofed source address sends them, and then the account's DoH rows.
	w, cost, set = planWorld(t)
	set(1_000*cost, 1_000*cost)
	const budget = 40
	w.in.caps.split = budget * cost
	var udp, doh []*telemetryv1.LogRow
	for n := range 3 * budget {
		udp = append(udp, w.ownRow(epA, 100+n, true))
	}
	for n := range budget {
		doh = append(doh, w.ownRow(epA, 500+n, false))
	}
	send(udp...)
	send(doh...)
	kept, named := map[uint8]int{}, map[uint8]int{}
	for _, r := range w.sink.raws() {
		if r.inDomains != rowNoSplit {
			kept[r.protocol]++
		}
		if r.inDomains == rowNamed {
			named[r.protocol]++
		}
	}
	u, d := uint8(commonv1.Protocol_PROTOCOL_UDP), uint8(commonv1.Protocol_PROTOCOL_DOH)
	if len(w.sink.raws()) != 4*budget || kept[u] != budget/2 || kept[d] != budget/2 || named[d] != budget/2 {
		t.Fatalf("after a udp flood of %d rows: %d stored, udp kept %d, DoH kept %d and named %d, want half of the budget of %d for each",
			len(udp), len(w.sink.raws()), kept[u], kept[d], named[d], budget)
	}
}

// worstSealedPerCost is the most sealed bytes one unit of LogRowCost can carry: a row is under 256 encoded bytes for each unit, it
// takes a few more for its frame in the batch, and random bytes do not compress.
const worstSealedPerCost = 260

// randomWire is a canonical wire name of n bytes (3 to 255) of random bytes, as an account's own server can answer.
func randomWire(r *rand.Rand, n int) []byte {
	out := make([]byte, 0, n)
	for left := n - 1; left > 1; {
		l := min(63, left-1)
		out = append(out, byte(l))
		for range l {
			b := byte(r.IntN(256))
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A' // a canonical name has no upper case
			}
			out = append(out, b)
		}
		left -= l + 1
	}
	return append(out, 0)
}

// randomRow is a row of an Endpoint of about size encoded bytes, nearly all of it a random name and CNAME chain.
func (w *world) randomRow(ep uuid.UUID, r *rand.Rand, size int) *telemetryv1.LogRow {
	qn := randomWire(r, 255)
	return w.row(ep, ago(w, time.Minute), func(row *telemetryv1.LogRow) {
		row.QnameWire = qn
		// The chain leaves the qname out, which a node would put first: a repeated name compresses, and this is the largest row the hub takes.
		for total := 0; ; {
			n := min(255, wire.MaxLogChainBytes-total, size-proto.Size(row)-4)
			if n < 3 {
				return
			}
			c := randomWire(r, n)
			row.CnameChain = append(row.CnameChain, c)
			total += len(c)
		}
	})
}

// The bytes of a node's day are sealed bytes (5.1), and the Node's bound for one account counts cost. So the bound holds in bytes only
// while two accounts at it, with the largest rows, fit the node's low-disk day.
//
// Mutations: LogRowCost counting more than 256 bytes a unit; LowDiskDayDivisor at 10, or at any number that leaves two such accounts no
// room in rows or in bytes; NodeAccountDayLogRows raised past the same.
func TestTwoAccountsAtTheNodesBoundWithTheLargestRowsFitTheLowDiskDay(t *testing.T) {
	w := newWorld(t, nil)
	r := rand.New(rand.NewPCG(1, 2))
	rows := make([]*telemetryv1.LogRow, 200)
	cost := 0
	for i := range rows {
		rows[i] = w.randomRow(epA, r, 1_279)
		if err := wire.ValidateLogRow(rows[i], w.clk.now().Unix()); err != nil {
			t.Fatal(err)
		}
		cost += wire.LogRowCost(rows[i])
	}
	per := len(w.logBatch(1, rows...).Sealed) / cost
	t.Logf("%d sealed bytes a unit", per)
	if per > worstSealedPerCost || per < 200 {
		t.Fatalf("a unit of the largest rows seals to %d bytes, want 200 to %d", per, worstSealedPerCost)
	}
	if two, day := uint64(2*NodeAccountDayLogRows), uint64(NodeDayLogRows)/LowDiskDayDivisor; two >= day {
		t.Fatalf("two accounts at the bound are %d rows of a low-disk day of %d", two, day)
	}
	if two, day := uint64(2*NodeAccountDayLogRows)*worstSealedPerCost, uint64(NodeDayLogBytes)/LowDiskDayDivisor; two >= day {
		t.Fatalf("two accounts at the bound are %d bytes of a low-disk day of %d", two, day)
	}
}

// One node and three accounts (5.6): A sends rows past its plan's ceiling, two accounts go on to the most a node may send for one, with
// the largest rows, and a third account's rows are still taken, with the disk normal and low. The node's day is charged by what it sends,
// not by what the hub stores.
//
// Mutations: the node's day cut to a tenth while the disk is low (the second account, or B, is turned away); a low-disk day that is not
// divided at all, or a day budget lowered (the last step takes a batch, or refuses one early).
func TestTwoAccountsAtTheNodesBoundLeaveTheNodesDayToTheOthers(t *testing.T) {
	for _, low := range []bool{false, true} {
		w, cost, set := planWorld(t)
		budget := NodeDayLogRows
		if low {
			budget /= LowDiskDayDivisor
			w.sink.mu.Lock()
			w.sink.pct = 15
			w.sink.mu.Unlock()
		}
		w.in.stateOnce(context.Background())
		set(2*cost, 1_000*cost)
		w.logs(epA, 5) // at least three of these are past A's ceiling, and the node's day is charged for all five
		if n := w.storedOf(tenA); n > 2 {
			t.Fatalf("low %v: A stored %d rows past its ceiling", low, n)
		}
		spend := func(rows, bytes int) {
			t.Helper()
			if !w.in.caps.intakeBudget(node1, w.clk.now(), rows, bytes, low) {
				t.Fatalf("low %v: the node's day has no room for %d rows and %d bytes more", low, rows, bytes)
			}
		}
		spend(NodeAccountDayLogRows-5, (NodeAccountDayLogRows-5)*worstSealedPerCost) // A, at the node's bound
		spend(NodeAccountDayLogRows, NodeAccountDayLogRows*worstSealedPerCost)       // a second account at it
		w.logs(epB, 2)
		if n := w.storedOf(tenB); n != 2 {
			t.Fatalf("low %v: B stored %d of 2 rows beside two accounts at the node's bound", low, n)
		}
		spend(budget-2*NodeAccountDayLogRows-2, 0) // the rows of every other account of the node, up to its last
		planBatch++
		if a := w.sendLogs(node1, w.logBatch(planBatch, w.row(epB, ago(w, time.Minute), nil))); a.Durable {
			t.Fatalf("low %v: a batch past the node's day was taken", low)
		}
	}
}

// nodeRow is a row as a node writes it: the chain begins with the qname, then the CNAME targets.
func (w *world) nodeRow(ep uuid.UUID, qname []byte, targets ...[]byte) *telemetryv1.LogRow {
	return w.row(ep, ago(w, time.Minute), func(r *telemetryv1.LogRow) {
		r.QnameWire = qname
		r.CnameChain = append([][]byte{qname}, targets...)
	})
}

// storedNames is the bytes of the names dns_raw holds for a row, as they are written there.
func storedNames(t *testing.T, row *telemetryv1.LogRow) (n int) {
	t.Helper()
	for _, b := range append([][]byte{row.QnameWire}, row.CnameChain...) {
		name, err := names.FromCanonicalWire(b)
		if err != nil {
			t.Fatal(err)
		}
		n += len(name.String())
	}
	return n
}

// The node of 5.6 lets one Endpoint send 15,000,000 of LogRowCost a day, and half as much again over udp, and counts nothing by names.
// The plan, the split budget and the Endpoint's day are scaled by a hundred: one Endpoint sends all of it in the longest random names,
// and the account's other Endpoint still has its rows on the default plan.
//
// Mutations: no share (the flood takes the whole ceiling); the share kept for the account and not for the Endpoint (the other Endpoint's
// long row is refused); every row of the account refused once a share is spent.
func TestOneEndpointsNodeDayOfLongNamesLeavesTheAccountsOtherEndpointItsRows(t *testing.T) {
	const scale = 100
	const plan, endpointDay = 60_000_000 / scale, 15_000_000 / scale
	w := newWorld(t, nil)
	r := rand.New(rand.NewPCG(5, 6))
	long := randomWire(r, 255)
	for _, shape := range []struct {
		what string
		row  *telemetryv1.LogRow
	}{
		{"no CNAME", w.nodeRow(epA, long)},
		{"a full chain", w.nodeRow(epA, long, randomWire(r, 255), randomWire(r, 255), randomWire(r, 255-4))},
	} {
		if err := wire.ValidateLogRow(shape.row, w.clk.now().Unix()); err != nil {
			t.Fatal(err)
		}
		cost, stored := uint32(wire.LogRowCost(shape.row)), storedNames(t, shape.row)
		if floodRows := uint64(endpointDay * 3 / 2 / cost); floodRows*uint64(stored/StoredNameBytesPerCost) < plan {
			t.Fatalf("%s: the flood would not reach the ceiling without a share", shape.what)
		}
		c := newCaps(w.clk.now())
		c.split = SplitRollupCost / scale
		d := newCapsDelta()
		ask := func(ep uuid.UUID, cost uint32, names int, udp bool) logVerdict {
			return c.logCharge(d, logAsk{node: node1, tenant: tenA, endpoint: ep, day: capsDay, ceiling: plan, cost: cost, names: names, udp: udp})
		}
		for _, udp := range []bool{false, true} {
			day := uint32(endpointDay)
			if udp {
				day /= 2
			}
			for sent := uint32(0); sent+cost <= day; sent += cost {
				ask(epA, cost, stored, udp)
			}
		}
		other := id(0xa2)
		for _, udp := range []bool{false, true} {
			if v := ask(other, cost, stored, udp); v.refused {
				t.Errorf("%s, udp %v: the other Endpoint's long row is refused after one Endpoint's flood", shape.what, udp)
			}
			if v := ask(other, 1, 20, udp); v.refused {
				t.Errorf("%s, udp %v: the other Endpoint's short row is refused after one Endpoint's flood", shape.what, udp)
			}
		}
		// What one Endpoint can take: the node's bound and an eighth of the plan for its names, half of the account's day.
		c.apply(d)
		if got := c.peek(node1, tenA, capsDay).log; got > plan/2+4*uint32(stored/StoredNameBytesPerCost)+4 {
			t.Errorf("%s: one Endpoint and four rows of another took %d of %d", shape.what, got, plan)
		}
	}
}

// What one Endpoint's whole Node day leaves its account depends on the plan and on the share the Endpoint is counted in (5.6). The
// flood is the worst the Node's budgets allow: udp first, while the account is under half of its plan, and in each of the two the
// longest names until the name share refuses one and short rows of the same cost after that. The Endpoint has a key of its own, or
// comes after the account's first 64 and is counted in the shared key. The plan, the split budget and the Endpoint's day are scaled by
// a hundred. Only the other transports of the account's other Endpoint are asked about: its udp rows stop at half of the plan.
//
// Mutations: the shared share at an Endpoint's eighth, or the shared key taken as one of the Endpoint's own (the flood takes less than
// stated); the shared share at the whole plan (the default plan leaves nothing); no share at all.
func TestWhatOneEndpointsNodeDayLeavesItsAccountDependsOnThePlanAndItsShare(t *testing.T) {
	const scale = 100
	const endpointDay = 15_000_000 / scale // udp: half as much again
	w := newWorld(t, nil)
	r := rand.New(rand.NewPCG(5, 6))
	long := randomWire(r, 255)
	for _, shape := range []struct {
		what string
		row  *telemetryv1.LogRow
	}{
		{"no CNAME", w.nodeRow(epA, long)},
		{"a full chain", w.nodeRow(epA, long, randomWire(r, 255), randomWire(r, 255), randomWire(r, 255-4))},
	} {
		cost, stored := uint32(wire.LogRowCost(shape.row)), storedNames(t, shape.row)
		for _, tc := range []struct {
			shared bool
			plan   uint32
			goesOn bool
		}{
			{false, 60_000_000 / scale, true},
			{false, 26_000_000 / scale, true},
			{false, 25_500_000 / scale, false},
			{true, 60_000_000 / scale, true},
			{true, 46_000_000 / scale, true},
			{true, 45_000_000 / scale, false},
		} {
			c := newCaps(w.clk.now())
			d := newCapsDelta()
			ask := func(ep uuid.UUID, cost uint32, names int, udp bool) logVerdict {
				return c.logCharge(d, logAsk{node: node1, tenant: tenA, endpoint: ep, day: capsDay, ceiling: tc.plan, cost: cost, names: names, udp: udp})
			}
			share := tc.plan / EndpointNameShare
			if tc.shared {
				share = tc.plan / SharedNameShare
				// The account's keys of their own go to others first, with no split budget so that each row makes one.
				c.split = 0
				for i := range AccountEndpointShares {
					ask(uuid.UUID{byte(i), 1, 0, 7}, cost, stored, false)
				}
			}
			c.split = SplitRollupCost / scale
			c.apply(d)
			d = newCapsDelta()
			before := c.peek(node1, tenA, capsDay).log
			for _, udp := range []bool{true, false} {
				day := uint32(endpointDay)
				if udp {
					day /= 2
				}
				names := stored
				for sent := uint32(0); sent+cost <= day; sent += cost {
					if ask(epA, cost, names, udp).refused {
						names = 20
					}
				}
			}
			c.apply(d)
			d = newCapsDelta()
			taken := c.peek(node1, tenA, capsDay).log - before
			what := fmt.Sprintf("%s, shared %v, plan %d", shape.what, tc.shared, tc.plan)
			// A few rows of slack: the row that crosses a bound is kept, and a refused row's cost is lost to the Node's day.
			slack := 3 * uint32(stored/StoredNameBytesPerCost)
			if want := min(endpointDay*3/2+share, tc.plan-before); taken+slack < want || taken > want+slack {
				t.Errorf("%s: one Endpoint took %d, want about %d", what, taken, want)
			}
			other := uuid.UUID{0, 1, 0, 7} // the first Endpoint, which has a key of its own where the flood is in the shared one
			if v := ask(other, 1, 20, false); v.refused == tc.goesOn {
				t.Errorf("%s: the other Endpoint's short row is refused %v", what, v.refused)
			}
			if v := ask(other, cost, stored, false); v.refused == tc.goesOn {
				t.Errorf("%s: the other Endpoint's long row is refused %v", what, v.refused)
			}
		}
	}
}

// Mutations: a udp row given the whole share, so that a spoofed source ends the long names of the Endpoint's own DoH; the share holding
// short rows too; a refusal of the share with no mark, or a mark that says disk.
func TestUDPAddsAtMostHalfOfAnEndpointsShareOfTheNameCharge(t *testing.T) {
	const ceiling = 8_000 // a share of 1,000: 100 rows that each add 10
	c := newCaps(time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC))
	c.split = 0
	n, a, ep := id(1), id(0xa), id(0xa1)
	d := newCapsDelta()
	rows := func(ep uuid.UUID, names int, udp bool) (accepted int) {
		for range 200 {
			if !c.logCharge(d, logAsk{node: n, tenant: a, endpoint: ep, day: capsDay, ceiling: ceiling, cost: 1, names: names, udp: udp}).refused {
				accepted++
			}
		}
		return accepted
	}
	if got := rows(ep, 11*StoredNameBytesPerCost, true); got != 50 {
		t.Fatalf("udp had %d long rows, want the 50 that add half of the share", got)
	}
	if got := rows(ep, 11*StoredNameBytesPerCost, false); got != 50 {
		t.Fatalf("the Endpoint's DoH had %d long rows after udp, want the other 50", got)
	}
	if got := rows(ep, 127, false); got != 200 {
		t.Fatalf("%d of 200 short rows after the share was spent", got)
	}
	c.apply(d)
	if m := marksOf(c); len(m) != 1 || !m[cutKey{a, capsDay, cutPlan}] {
		t.Fatalf("marks %v", m)
	}
}

// Mutations: the split count or the shares not saved (a restart gives each budget again); unapply leaving either charged, so that a piece
// judged twice pays twice; yesterday's shares forgotten; shares that outlive yesterday or their account; an Endpoint given a key of its
// own past the bound.
func TestTheSplitCountAndTheEndpointSharesSurviveARestartAndLeaveWithTheirDay(t *testing.T) {
	start := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	c := newCaps(start)
	c.split = 1
	n, a, ep := id(1), id(0xa), id(0xa1)
	ask := logAsk{node: n, tenant: a, endpoint: ep, day: capsDay, ceiling: 8_000, cost: 1, names: 11 * StoredNameBytesPerCost}
	d := newCapsDelta()
	c.logCharge(d, ask) // keeps its split and pays LogRowCost
	c.logCharge(d, ask) // past it: pays for its names
	c.apply(d)
	key := endKey{slotKey{n, a, capsDay}, ep}
	want := slot{log: 12, split: 1}
	if got := c.peek(n, a, capsDay); got != want || c.ends[key] != 10 {
		t.Fatalf("slot %+v and share %d, want %+v and 10", got, c.ends[key], want)
	}
	path := filepath.Join(t.TempDir(), "caps.bin")
	if err := c.save(path, false); err != nil {
		t.Fatal(err)
	}
	c2 := newCaps(start)
	if err := c2.load(path, start); err != nil {
		t.Fatal(err)
	}
	if got := c2.peek(n, a, capsDay); got != want || c2.ends[key] != 10 {
		t.Fatalf("after a restart slot %+v and share %d", got, c2.ends[key])
	}
	c.unapply(d)
	if got := c.peek(n, a, capsDay); got != (slot{}) || c.ends[key] != 0 {
		t.Fatalf("after unapply slot %+v and share %d", got, c.ends[key])
	}
	c2.Prune(map[uuid.UUID]TenantInfo{a: {}})
	if len(c2.ends) != 1 {
		t.Fatal("an account that is in the maps lost its shares")
	}
	c2.Prune(map[uuid.UUID]TenantInfo{})
	if len(c2.ends) != 0 {
		t.Fatal("a share of an account that left the maps stays")
	}
	c.Roll(start.Add(24 * time.Hour))
	if len(c.ends) != 1 {
		t.Fatal("yesterday's share is forgotten")
	}
	c.Roll(start.Add(48 * time.Hour))
	if len(c.ends) != 0 || len(c.own) != 0 {
		t.Fatalf("%d shares and %d counts of the day before yesterday stay", len(c.ends), len(c.own))
	}
	if got := c.peek(n, a, capsDay); got != (slot{}) {
		t.Fatalf("the slot is %+v after unapply", got) // the slot itself stays until its day leaves, and here holds nothing
	}

	full := newCaps(start)
	full.split = 0
	for i := range MaxEndpointShares {
		full.ends[endKey{slotKey{n, a, capsDay}, uuid.UUID{byte(i), byte(i >> 8), byte(i >> 16), 7}}] = 1
	}
	d = newCapsDelta()
	if full.logCharge(d, ask).refused {
		t.Fatal("a row refused because the table of shares is full")
	}
	full.apply(d)
	if _, own := full.ends[key]; own || len(full.ends) != MaxEndpointShares+1 || full.ends[endKey{slotKey: key.slotKey}] != 10 {
		t.Fatalf("%d shares with a full table, want the %d and the account's shared one", len(full.ends), MaxEndpointShares)
	}
}

// One account cannot switch off the share of another (S4-1): it may delete Endpoints and make new ones without end, and a stolen resolver
// ID of the other account must still stop at one Endpoint's share. Past its own keys an account, and past the table's every account, is
// counted in the account's shared key, which holds a share too.
//
// Mutations: no bound for one account (A's Endpoints fill the table, and B's Endpoints share one key, so B's flood takes the other's long
// rows with it); a full table that counts nothing (B's flood takes B's whole ceiling); a shared key held to no share, or to the share of
// one Endpoint; the account's count of keys not rebuilt from caps.bin, or not dropped with its day; a row let through uncounted when
// there is no place left at all.
func TestOneAccountCannotSwitchOffAnothersEndpointShare(t *testing.T) {
	start := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	// B's plan gives an Endpoint a share of 1,000, 100 rows that each add 10 for their names, and the shared key four times as much.
	const ceiling, long, inShare, inShared = 8_000, 11 * StoredNameBytesPerCost, 100, 400
	n, a, b := id(1), id(0xa), id(0xb)
	endpoint := func(i int) uuid.UUID { return uuid.UUID{byte(i), byte(i >> 8), byte(i >> 16), 7} }
	rows := func(c *caps, tenant, ep uuid.UUID, names, sent int) (accepted int) {
		for range sent {
			d := newCapsDelta()
			if !c.logCharge(d, logAsk{node: n, tenant: tenant, endpoint: ep, day: capsDay, ceiling: ceiling, cost: 1, names: names}).refused {
				accepted++
			}
			c.apply(d)
		}
		return accepted
	}

	// A, on the largest plan, sends one long row from each of more Endpoints than the table holds.
	c := newCaps(start)
	c.split = 0
	d := newCapsDelta()
	for i := range MaxEndpointShares + MaxSharedShares + 1 {
		c.logCharge(d, logAsk{node: n, tenant: a, endpoint: endpoint(i), day: capsDay, ceiling: 500_000_000, cost: 1, names: long})
	}
	if len(d.ends) != AccountEndpointShares+1 {
		t.Fatalf("one account put %d keys in one piece, want its %d and the shared one", len(d.ends), AccountEndpointShares)
	}
	c.apply(d)
	if len(c.ends) != AccountEndpointShares+1 {
		t.Fatalf("one account holds %d keys, want its %d and the shared one", len(c.ends), AccountEndpointShares)
	}
	if got := rows(c, b, endpoint(1), long, 2*inShare); got != inShare {
		t.Fatalf("B's flood had %d long rows, want its Endpoint's share of %d", got, inShare)
	}
	if got := rows(c, b, endpoint(2), long, 1); got != 1 {
		t.Fatal("B's other Endpoint lost its long row to the flood of the first")
	}

	// The shared key is held to a share too: B's Endpoints past its own keys are out when it is spent, B's own keys are not.
	c = newCaps(start)
	c.split = 0
	for i := range AccountEndpointShares {
		rows(c, b, endpoint(i), long, 1)
	}
	if got := rows(c, b, endpoint(AccountEndpointShares), long, 2*inShared); got != inShared {
		t.Fatalf("%d long rows through the shared key, want the %d of the shared share", got, inShared)
	}
	if got := rows(c, b, endpoint(AccountEndpointShares+1), long, 1); got != 0 {
		t.Fatal("a further Endpoint got a long row through a spent shared key")
	}
	if got := rows(c, b, endpoint(0), long, 1); got != 1 {
		t.Fatal("an Endpoint with a key of its own was stopped by the shared one")
	}

	// After a restart the account still has no more keys of its own, and the count leaves with the day.
	path := filepath.Join(t.TempDir(), "caps.bin")
	if err := c.save(path, false); err != nil {
		t.Fatal(err)
	}
	restarted := newCaps(start)
	if err := restarted.load(path, start); err != nil {
		t.Fatal(err)
	}
	restarted.split = 0
	held := len(restarted.ends)
	if got := rows(restarted, b, endpoint(AccountEndpointShares+2), long, 1); got != 0 || len(restarted.ends) != held {
		t.Fatalf("after a restart B made a key past its own: %d rows, %d keys of %d", got, len(restarted.ends), held)
	}
	restarted.Roll(start.Add(daySlots * 24 * time.Hour))
	if len(restarted.ends) != 0 || len(restarted.own) != 0 {
		t.Fatalf("%d keys and %d counts after their day left", len(restarted.ends), len(restarted.own))
	}

	// A table filled by many accounts: B's Endpoints have no key of their own, and B's flood still stops at a share.
	fill := func(keys int) *caps {
		c := newCaps(start)
		c.split = 0
		for i := range keys {
			c.ends[endKey{slotKey{n, a, capsDay}, endpoint(i)}] = 1
		}
		return c
	}
	c = fill(MaxEndpointShares)
	if got := rows(c, b, endpoint(1), long, 2*inShared); got != inShared {
		t.Fatalf("with a full table B's flood had %d long rows, want the %d of the shared share", got, inShared)
	}
	if got := rows(c, b, endpoint(2), 20, 50); got != 50 {
		t.Fatalf("B had %d of 50 short rows beside the flood", got)
	}
	// No place for a shared key either: the long row is refused, the short one is not.
	c = fill(MaxEndpointShares + MaxSharedShares)
	if got := rows(c, b, endpoint(1), long, 3); got != 0 || len(c.ends) != MaxEndpointShares+MaxSharedShares {
		t.Fatalf("with no place left: %d long rows and %d keys", got, len(c.ends))
	}
	if got := rows(c, b, endpoint(1), 20, 3); got != 3 {
		t.Fatalf("with no place left B had %d of 3 short rows", got)
	}
}

// A hub of the form before this one left a caps.bin with no split count. Mutations: the file refused (the day's ceiling is forgotten);
// the split count started at zero (the budget opens again in the middle of a day); the whole log count taken for it.
func TestACapsFileOfTheFirstFormKeepsWhatWasSpent(t *testing.T) {
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	n, a, b := id(1), id(0xa), id(0xb)
	raw := []byte("CZCAP1\n")
	raw = binary.BigEndian.AppendUint64(raw, uint64(capsDay))
	raw = binary.BigEndian.AppendUint32(raw, 1)
	raw = append(raw, n[:]...)
	for range 3 {
		raw = binary.BigEndian.AppendUint64(raw, 0)
	}
	raw = binary.BigEndian.AppendUint32(raw, 2)
	for _, x := range []struct {
		tenant uuid.UUID
		log    uint32
	}{{a, SplitRollupCost + 5}, {b, 100}} {
		raw = append(raw, x.tenant[:]...)
		for day := range int64(daySlots) {
			var log uint32
			if day == capsDay%daySlots {
				log = x.log
			}
			raw = binary.BigEndian.AppendUint32(raw, log)
			raw = binary.BigEndian.AppendUint32(raw, 0)
		}
	}
	path := filepath.Join(t.TempDir(), "caps.bin")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	c := newCaps(now)
	if err := c.load(path, now); err != nil {
		t.Fatal(err)
	}
	if got, want := c.peek(n, a, capsDay), (slot{log: SplitRollupCost + 5, split: SplitRollupCost}); got != want {
		t.Errorf("A came back as %+v, want %+v", got, want)
	}
	if got, want := c.peek(n, b, capsDay), (slot{log: 100, split: 100}); got != want {
		t.Errorf("B came back as %+v, want %+v", got, want)
	}
}

// Past the split budget a row also pays for the names dns_raw stores (5.6), so an account's ceiling is a bound on its stored names too.
// A row with an ordinary name pays its LogRowCost, although a node's chain begins with the qname and the name is stored twice; and one
// Endpoint's long names stop at its share while the account's other Endpoint goes on.
//
// Mutations: no extra charge, or the extra charge left out of the account's slot; the charge counting the qname without the chain, or
// the wire bytes and not the stored text; rows before the split charged by names; one unit over the whole 64-byte steps (the row of a
// 40-character name costs 2); no share, or the judge asking it for the account and not for the row's Endpoint (the second Endpoint is
// refused); the extra charge spent on another account's key.
func TestPastTheSplitBudgetAnAccountsStoredNamesStayUnderItsCeiling(t *testing.T) {
	const split, ceiling, sent = 20, 800, 60
	w, cost, set := planWorld(t)
	set(ceiling*cost, ceiling*cost)
	w.in.caps.split = split
	// A second Endpoint of A.
	epA2 := id(0xa2)
	w.maps.m.Endpoints[epA2] = tenA
	w.view.pair[epA2] = []uuid.UUID{node1}
	w.view.level[epA2] = commonv1.AnalyticsLevel_ANALYTICS_LEVEL_FULL

	r := rand.New(rand.NewPCG(3, 4))
	day := w.clk.now().Add(-time.Minute).Unix() / dayLen
	costOf := map[string]uint32{} // by stored qname, which the random rows do not share
	long := func(ep uuid.UUID, n int) []*telemetryv1.LogRow {
		rows := make([]*telemetryv1.LogRow, n)
		for i := range rows {
			rows[i] = w.randomRow(ep, r, 1_279)
			qn, err := names.FromCanonicalWire(rows[i].QnameWire)
			if err != nil {
				t.Fatal(err)
			}
			costOf[qn.String()] = uint32(wire.LogRowCost(rows[i]))
		}
		return rows
	}
	send := func(rows ...*telemetryv1.LogRow) {
		t.Helper()
		planBatch++
		if a := w.sendLogs(node1, w.logBatch(planBatch, rows...)); !a.Durable {
			t.Fatalf("ack %+v", a)
		}
		w.step(streamLogs)
	}
	// charged is what A's stored rows come to by the rule, the extra over LogRowCost among it, and the largest extra of one row.
	charged := func() (total, extra, most uint32, stored map[uuid.UUID]int) {
		stored = map[uuid.UUID]int{}
		for _, row := range w.sink.raws() {
			if row.tenant != tenA {
				continue
			}
			stored[row.endpoint]++
			c, ok := costOf[row.qname]
			if !ok {
				t.Fatalf("a row the test did not send: %q", row.qname)
			}
			if row.inDomains == rowNoSplit {
				n := len(row.qname)
				for _, part := range row.chain {
					n += len(part)
				}
				if names := uint32(n / StoredNameBytesPerCost); names > c {
					extra, most, c = extra+names-c, max(most, names-c), names
				}
			}
			total += c
		}
		return total, extra, most, stored
	}

	first := long(epA, 1)[0]
	send(first)
	if got, want := w.in.caps.peek(node1, tenA, day).log, uint32(wire.LogRowCost(first)); got != want {
		t.Fatalf("a row under the split budget was charged %d, want its LogRowCost %d", got, want)
	}
	send(long(epA, sent)...)
	total, extra, most, stored := charged()
	if got := w.in.caps.peek(node1, tenA, day).log; got != total || extra == 0 {
		t.Fatalf("A's slot holds %d, its stored rows come to %d with %d of it for names", got, total, extra)
	}
	// The row that crosses the share is kept, so one row may stand over it.
	if share := ceiling * cost / EndpointNameShare; extra > share+most || stored[epA] > sent {
		t.Fatalf("one Endpoint added %d for names over its share of %d, and stored %d of %d long rows", extra, share, stored[epA], sent+1)
	}

	// The ordinary row of a node: a name of 40 characters, stored as the qname and again at the head of the chain.
	name40 := wireName(strings.Repeat("a", 36), "com")
	short := w.nodeRow(epA, name40)
	if n := storedNames(t, short); n != 80 {
		t.Fatalf("the row stores %d name bytes, want 80", n)
	}
	costOf[strings.Repeat("a", 36)+".com"] = uint32(wire.LogRowCost(short))
	before := w.in.caps.peek(node1, tenA, day).log
	send(short)
	if got, want := w.in.caps.peek(node1, tenA, day).log-before, uint32(wire.LogRowCost(short)); got != want {
		t.Fatalf("a row of a 40-character name past the split, with its Endpoint's share spent, was charged %d, want its LogRowCost %d", got, want)
	}

	send(long(epA2, 2)...)
	total, _, _, after := charged()
	if after[epA2] != 2 || w.in.caps.peek(node1, tenA, day).log != total {
		t.Fatalf("A's other Endpoint stored %d of 2 long rows; slot %d, rows come to %d", after[epA2], w.in.caps.peek(node1, tenA, day).log, total)
	}

	w.logs(epB, ceiling+10)
	if n := w.storedOf(tenB); n != ceiling {
		t.Fatalf("B stored %d rows of short names, want %d: each costs %d", n, ceiling, cost)
	}
}

// An account may have thousands of Endpoints, and only the first 64 of a (node, day) have a share of their own. The others, with the
// ordinary CDN chains of 145 bytes in 3 rows of 10, lose nothing while the account is under its ceiling; a flood of one of them still
// leaves the account most of its day.
//
// Mutations: the shared key held to one Endpoint's share (the honest Endpoints past the 64th are refused far under the ceiling); the
// shared key held to no share (the flood takes the account to its ceiling).
func TestTheEndpointsPastTheOwnSharesLoseNothingUnderTheCeiling(t *testing.T) {
	start := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	const ceiling, endpoints = 60_000, 400
	n, a := id(1), id(0xa)
	endpoint := func(i int) uuid.UUID { return uuid.UUID{byte(i), byte(i >> 8), 0, 7} }
	c := newCaps(start)
	c.split = 0
	d := newCapsDelta()
	ask := func(ep uuid.UUID, names int) logVerdict {
		return c.logCharge(d, logAsk{node: n, tenant: a, endpoint: ep, day: capsDay, ceiling: ceiling, cost: 1, names: names})
	}
	rows := 0
	for ; ; rows++ {
		names := 40
		if (rows/endpoints+rows%endpoints)%10 < 3 {
			names = 145
		}
		v := ask(endpoint(rows%endpoints), names)
		if !v.refused {
			continue
		}
		if v.before < ceiling {
			t.Fatalf("row %d of Endpoint %d is refused at %d of %d", rows, rows%endpoints, v.before, ceiling)
		}
		break
	}
	if rows < ceiling/2 {
		t.Fatalf("only %d rows reached the ceiling", rows)
	}

	d = newCapsDelta()
	c = newCaps(start)
	c.split = 0
	for i := range AccountEndpointShares + 2 {
		ask(endpoint(i), 145)
	}
	taken := 0
	for !ask(endpoint(AccountEndpointShares), 11*StoredNameBytesPerCost).refused {
		if taken++; taken > ceiling {
			t.Fatal("a flood inside the shared group is never refused")
		}
	}
	if v := ask(endpoint(AccountEndpointShares+1), 40); v.refused || v.before >= ceiling*3/4 {
		t.Fatalf("after the flood a short row of the group is refused %v, at %d of %d", v.refused, v.before, ceiling)
	}
	if ask(endpoint(0), 145).refused {
		t.Fatal("an Endpoint with a share of its own was stopped by the group's flood")
	}
}

// Honest accounts make a share for each active Endpoint, node and day. After a month of them the table still has room, so an account of
// the new day tells its own Endpoints apart as on the first.
//
// Mutation: the shares kept as long as the day slots (26 accounts of 64 Endpoints pass MaxEndpointShares within the 32 days, and the
// account of the last day has no share of its own).
func TestAMonthOfHonestTrafficLeavesANewDaysAccountItsOwnShares(t *testing.T) {
	start := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	c := newCaps(start)
	c.split = 0
	n := id(1)
	endpoint := func(account, i int) uuid.UUID { return uuid.UUID{byte(account), byte(i), 0, 7} }
	const accounts = 26
	for day := range int64(31) {
		c.Roll(start.Add(time.Duration(day) * 24 * time.Hour))
		d := newCapsDelta()
		for account := range accounts {
			for i := range AccountEndpointShares {
				c.logCharge(d, logAsk{node: n, tenant: id(byte(account + 1)), endpoint: endpoint(account, i), day: capsDay + day,
					ceiling: 60_000_000, cost: 1, names: 145})
			}
		}
		c.apply(d)
		own := c.own[slotKey{n, id(1), capsDay + day}]
		if own != AccountEndpointShares {
			t.Fatalf("day %d: the first account has %d shares of its own, want %d; %d keys held", day, own, AccountEndpointShares, len(c.ends))
		}
		if last := c.own[slotKey{n, id(accounts), capsDay + day}]; last != AccountEndpointShares {
			t.Fatalf("day %d: the last account has %d shares of its own, want %d; %d keys held", day, last, AccountEndpointShares, len(c.ends))
		}
	}
	if held, two := len(c.ends), 2*accounts*AccountEndpointShares; held != two || len(c.own) != 2*accounts {
		t.Fatalf("%d keys and %d counts after a month, want the %d and %d of two days", held, len(c.own), two, 2*accounts)
	}
}
