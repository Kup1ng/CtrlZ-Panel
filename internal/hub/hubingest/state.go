package hubingest

import (
	"context"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The disk thresholds of 5.4, in percent free of the ClickHouse disk.
const (
	DiskLowPct   = 20 // every ceiling and the day budget are a tenth
	DiskPausePct = 12 // the log stream pauses and every counter row is folded
	// DelayedAfter is how far behind the newest inserted ts may be, with a WAL that is not empty, before the stream is "delayed" (5.5).
	DelayedAfter = 10 * time.Minute
)

// dropGone deletes, unread, the WAL of a node that is revoked or has been absent from two reads of `nodes` in a row (5.3): what a stolen
// node left behind ends with its revoke. It counts the records and raises ingest_wal_dropped. The directory listing is at most every 5 s.
func (w *streamWriter) dropGone() {
	in := w.in
	now := in.cfg.Now()
	if !w.goneAt.IsZero() && now.Sub(w.goneAt) < 5*time.Second {
		return
	}
	w.goneAt = now
	set := in.set(w.s)
	known, err := set.nodes()
	if err != nil {
		return
	}
	for _, id := range in.cfg.Maps.Gone(known) {
		n, err := set.drop(id)
		if err != nil {
			in.st.add("wal_drop_failed", 1)
			continue
		}
		in.st.add("wal_dropped_records", uint64(n))
		in.alert.fire("warning", store.HubAlertIngestWALDropped, id.String())
		_ = in.cp.update(func(d *cpFile) {
			if nd := d.Nodes[id.String()]; nd != nil {
				*nd.of(w.s.name()) = cpPos{}
			}
		})
	}
}

// backlog is the bytes the WALs of a stream hold.
func (in *Ingest) backlog(s streamKind) int64 {
	var n int64
	for _, ns := range in.set(s).all() {
		n += ns.log.Size()
	}
	return n
}

// stateLoop reads the disk and writes analytics_ingest_state every StateEvery (5.5).
func (in *Ingest) stateLoop(ctx context.Context) {
	t := time.NewTicker(in.cfg.StateEvery)
	defer t.Stop()
	for {
		in.stateOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (in *Ingest) stateOnce(ctx context.Context) {
	now := in.cfg.Now()
	if pct, err := in.cfg.Sink.DiskFreePct(ctx); err == nil {
		in.diskPct.Store(int32(pct))
		low := pct < DiskLowPct
		in.diskLow.Store(low)
		if low {
			in.alert.fire("critical", store.HubAlertClickHouseDisk, "hub")
		}
	}
	for _, s := range []streamKind{streamLogs, streamCounters} {
		i := int(s) - 1
		st := store.HubIngestState{BacklogBytes: in.backlog(s), State: "ok", DiskFreePct: int(in.diskPct.Load())}
		if v := in.newest[i].Load(); v > 0 {
			st.NewestTS = time.Unix(v, 0).UTC()
		}
		if v := in.lastInsert[i].Load(); v > 0 {
			st.LastInsertAt = time.Unix(v, 0).UTC()
		}
		var at int64
		in.cp.read(func(d *cpFile) {
			if p := d.stream(s.name()).Piece; p != nil {
				at = p.MapsAt
			}
		})
		if m := in.cfg.Maps.Current(); at == 0 && m != nil {
			at = m.At.Unix()
		}
		if at > 0 {
			st.JudgedFrom = time.Unix(at, 0).UTC()
		}
		switch {
		case in.stopped.Load() || s == streamLogs && in.paused.Load():
			st.State = "stopped"
		case st.BacklogBytes > 0 && !st.NewestTS.IsZero() && now.Sub(st.NewestTS) > DelayedAfter:
			st.State = "delayed"
			in.alert.fire("warning", store.HubAlertIngestDelayed, s.name())
		}
		wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		if err := in.cfg.DB.HubIngestStateWrite(wctx, s.name(), st); err != nil {
			in.st.add("state_write_failed", 1)
		}
		cancel()
	}
}
