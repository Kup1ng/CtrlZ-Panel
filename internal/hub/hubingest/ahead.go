package hubingest

import (
	"context"
	"os"

	"github.com/google/uuid"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
)

// One piece ahead (P5 5.4, T-292). In a backlog the log writer makes the next piece (read, open, judge, encode, write its file) while
// the current one inserts, so that the hub's work and ClickHouse's do not take turns. It is safe because the piece made ahead is not
// named until the current one is finished and it has been asked again whether each of its rows would still be stored: until then it is in
// no checkpoint, no ceiling is charged for it, nothing of it is counted and nothing inserted, so dropping it costs only its work.

// aheadRun is the goroutine that makes the next piece. From startAhead to join the readers, the last seq and the record in hand are the
// goroutine's; the writer only calls the sink meanwhile, so no lock is needed for them. It also reads the nodes' turns, which the writer
// set when it named the piece now inserting and does not set again before join.
type aheadRun struct {
	done chan struct{}
	made *sealed // nil when there was nothing to read, or the piece could not be made
}

// After aheadDrops pieces made ahead in a row that did not stand, none is made for aheadPause. One account can make a piece not stand by
// changing a level while its rows are in it, and everybody's rows would then be judged and written twice, piece after piece.
const (
	aheadDrops = 3
	aheadPause = MapsEvery
)

// aheadLimit is where the piece made ahead of sp is cut: as any log piece, less what sp took over that, so that the two together stay
// within LogPiecesBytes (memory.go). A piece goes over by at most its last record. A quarter is always left, or one large record in sp
// would end the overlap.
func (in *Ingest) aheadLimit(sp *sealed) pieceLimit {
	l := in.pieceLimit()
	l.held = max(l.held-max(0, sp.held-l.held), l.held/4, 1)
	return l
}

// looksAhead says whether the next piece is made while sp inserts. Only in a backlog (sp was cut with records left), so a stream that
// keeps up runs as if this file did not exist; only for the logs, because a folded counter row has lost its client and could not be asked
// again; and not while nothing would be named anyway. How large sp is does not matter: in a backlog of long names every piece is cut by
// its size, and a condition on it would end the overlap for every account.
func (w *streamWriter) looksAhead(sp *sealed) bool {
	in := w.in
	// A clock that was set back does not make the pause last: only a time within aheadPause ahead is one.
	if d := w.noAhead.Sub(in.cfg.Now()); d > 0 && d <= aheadPause {
		return false
	}
	return w.s == streamLogs && sp.more && (in.cfg.Ready == nil || in.cfg.Ready()) && !w.diskPaused()
}

func (w *streamWriter) startAhead(ctx context.Context, lim pieceLimit) *aheadRun {
	a := &aheadRun{done: make(chan struct{})}
	safego.Go(w.in.cfg.Log, unitAhead, func() {
		defer close(a.done)
		if safego.Run(w.in.cfg.Log, unitAhead, func() { a.made = w.makeAhead(ctx, lim) }) {
			// No attempt is counted against the record here: the serial pass that follows meets it, and counts it as it always did.
			w.in.st.add("writer_panic", 1)
			w.cur, a.made = curRecord{}, nil
		}
	})
	return a
}

// join waits for the goroutine and takes back what it owned.
func (w *streamWriter) join(a *aheadRun) *sealed {
	from := w.in.stages.now()
	<-a.done
	w.in.stages.add(w.s, stageWait, from)
	return a.made
}

// makeAhead judges, encodes and writes the next piece. A piece whose file cannot be written is given up: the serial pass meets the same
// disk and reports it.
func (w *streamWriter) makeAhead(ctx context.Context, lim pieceLimit) *sealed {
	judged := w.in.cfg.Now()
	p := w.gather(ctx, lim)
	if p == nil {
		return nil
	}
	sp, err := w.seal(p)
	if err != nil {
		return nil
	}
	sp.judged = judged
	return sp
}

// stillStands says whether a judging made now would still store every row of the piece made ahead (5.4 One piece ahead item 4). It is
// asked of each row and not of the piece, because what a row hangs on (a level, a floor, a pair) is per Endpoint and changes at any time.
// One no drops the whole piece: a part of it could not be dropped without judging it again, which is what follows anyway.
//
// What a row cannot be asked (the plan's ceiling, the domain names of the day) is bounded by the age: at most one refresh of the maps.
func (w *streamWriter) stillStands(sp *sealed) bool {
	in := w.in
	now := in.cfg.Now()
	if age := now.Sub(sp.judged); age < 0 || age > MapsEvery || in.diskLow.Load() != sp.low {
		return false
	}
	m, set := in.cfg.Maps.Current(), in.set(w.s)
	for node, ns := range sp.wals {
		if st, ok := m.Nodes[node]; !ok || st == "revoked" || set.get(node) != ns {
			return false
		}
	}
	for _, b := range sp.blocks {
		if b.tbl != tableRaw {
			return false // a kind of row this check does not know how to ask is never taken on trust
		}
		for i := range b.raw {
			r := &b.raw[i]
			tenant, ok := m.Endpoints[r.endpoint]
			if !ok || tenant != r.tenant {
				return false
			}
			ti, ok := m.Tenants[tenant]
			if !ok || !tenantLive(ti) || uint8(ti.RawRetentionDay) != r.ttlDays || uint8(ti.AggMonths) != r.ttlMonths {
				return false
			}
			if fl := m.Floor(tenant, r.endpoint, true); !fl.IsZero() && r.ts < fl.Unix() {
				return false
			}
			if !in.cfg.View.Allowed(r.endpoint, r.node, now) {
				return false
			}
			var hash []byte
			if r.client != uuid.Nil {
				hash = r.client[:]
			}
			if lvl, ok := in.cfg.View.Level(r.endpoint, hash); !ok || lvl != commonv1.AnalyticsLevel_ANALYTICS_LEVEL_FULL {
				return false
			}
		}
	}
	return true
}

// publishAhead names and inserts the piece made ahead when it still stands. published is false with no error when it did not: it is
// gone, and the caller judges its records again in the same pass, with the state of now.
func (w *streamWriter) publishAhead(ctx context.Context) (published bool, err error) {
	in, sp := w.in, w.next
	// A piece that came out small waits out the idle time as any other; it is asked afterwards, so the answer is fresh when it is named.
	if err := w.settle(ctx, sp.rows, sp.full); err != nil {
		return false, err
	}
	from := in.stages.now()
	ok := w.stillStands(sp)
	in.stages.add(w.s, stageCheck, from)
	if !ok {
		w.rejudge()
		if w.drops++; w.drops >= aheadDrops {
			w.drops, w.noAhead = 0, in.cfg.Now().Add(aheadPause)
		}
		return false, nil
	}
	w.drops = 0
	if err := w.writeGaps(ctx, sp.gaps); err != nil {
		return false, err
	}
	w.next = nil
	if err := w.publish(ctx, sp); err != nil {
		return true, err
	}
	if len(sp.blocks) > 0 {
		in.stages.of(w.s).ahead.Add(1)
	}
	return true, nil
}

// dropAhead forgets the piece made ahead and says whether there was one. Nothing names it and nothing of it was charged, so what is left
// to do is its file, the readers and judged_from, which it must not hold back: the purge of a Clear Analytics waits on that.
func (w *streamWriter) dropAhead() bool {
	sp := w.next
	if sp == nil {
		return false
	}
	w.next = nil
	if len(sp.blocks) > 0 {
		_ = os.Remove(join(w.in.cfg.Dir, "pieces", pieceFile(w.s, sp.blocks[0].seq)))
	}
	w.in.judging[int(w.s)-1].Store(0)
	w.rewind()
	w.in.stages.of(w.s).dropped.Add(1)
	return true
}

// rejudge drops the piece made ahead because its records are to be judged by the state of now, and counts it.
func (w *streamWriter) rejudge() {
	if w.dropAhead() {
		w.in.st.add("piece_rejudged", 1)
	}
}

// rewind sends every reader of the stream back to the positions, so the next piece reads from where the last stored one ended.
func (w *streamWriter) rewind() {
	for _, ns := range w.in.set(w.s).all() {
		if ns.rd != nil {
			ns.rd.Close()
			ns.rd = nil
		}
	}
}
