package hubingest

import (
	"context"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubwal"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The disk thresholds of 5.4, in percent free of the ClickHouse disk.
const (
	DiskLowPct   = 20 // every ceiling is a tenth or less, and the node's day is divided by LowDiskDayDivisor
	DiskPausePct = 12 // the log stream pauses and every counter row is folded
	// DelayedAfter is how far behind the newest inserted ts may be, with a WAL that has not been empty for as long, before the stream is
	// "delayed" (5.5).
	DelayedAfter = 10 * time.Minute
	// DiskCloseMargin is how far above DiskLowPct the disk must be before clickhouse_disk is ended: a disk that merges push across the line
	// every few seconds is one open alert, not a row for each crossing.
	DiskCloseMargin = 5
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
			if len(d.Attempts) > 0 {
				d.pruneAttempts(w.s.name(), id.String(), hubwal.Pos{}, true)
			}
		})
	}
}

// backlog is the bytes the WALs of a stream hold that no piece has stored: from each node's position in the checkpoint on. The size of the
// files would count the part of the active segment that is already stored, so a quiet stream would read as one with a backlog for ever.
func (in *Ingest) backlog(s streamKind) int64 {
	var n int64
	in.cp.read(func(d *cpFile) {
		for _, ns := range in.set(s).all() {
			var pos hubwal.Pos
			if nd := d.Nodes[ns.node.String()]; nd != nil {
				pos = nd.of(s.name()).Pos
			}
			n += ns.log.Unread(pos)
		}
	})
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
	in.statLog.write(in.st.snapshot())
	pct, derr := in.cfg.Sink.DiskFreePct(ctx)
	switch {
	case derr == nil:
		in.faults.ok(opDisk)
	case ctx.Err() == nil:
		// The free percent stays as it was (unknown at the start), so a ClickHouse that refuses this read must say so: nothing else does.
		in.faults.failed(opDisk, derr)
	}
	if derr == nil {
		in.diskPct.Store(int32(pct))
		low := pct < DiskLowPct
		in.diskLow.Store(low)
		switch {
		case low:
			in.alert.fire("critical", store.HubAlertClickHouseDisk, "hub")
		case pct >= DiskLowPct+DiskCloseMargin:
			in.alert.ok(store.HubAlertClickHouseDisk, "hub")
		}
	}
	in.writeCuts(ctx, now)
	// A day roll ends the node_log_budget of every node it had turned away, whether or not the node has sent since.
	for _, n := range in.caps.budgetEnded(now) {
		in.alert.ok(store.HubAlertNodeLogBudget, n.String())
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
		// judged_from is the oldest maps_at of the pieces that can still be stored, the one in the checkpoint and the one being built or made
		// ahead of it, and that of the maps in use only when there is neither (5.5): the maps in use are newer whenever a refresh lands
		// during a build, and the purge of a Clear Analytics waits on this value. The maps are read before the other two, and a build says
		// its maps_at before it takes the maps, so the value is never newer than a piece that starts while this look is taken.
		var inUse int64
		if m := in.cfg.Maps.Current(); m != nil {
			inUse = m.At.Unix()
		}
		at := in.judging[i].Load()
		in.cp.read(func(d *cpFile) {
			if p := d.stream(s.name()).Piece; p != nil && (at == 0 || p.MapsAt < at) {
				at = p.MapsAt
			}
		})
		if at == 0 {
			at = inUse
		}
		if at > 0 {
			st.JudgedFrom = time.Unix(at, 0).UTC()
		}
		// With nothing inserted since this start the stream is as late as it has had a backlog: a hub that starts while ClickHouse is down or
		// not migrated has no newest ts, and must still say delayed when the WAL fills.
		behind := st.NewestTS
		if behind.IsZero() {
			behind = in.started.t
		}
		// The stopped flag is not kept over a restart, so "not stopped" says nothing about ClickHouse until this process has seen it answer:
		// the gate has opened, and the stream has inserted or has nothing to insert. Before that an alert an earlier process raised for a
		// ClickHouse that is still down would be ended at the first look.
		if !in.stopped[i].Load() && in.gate.Load() && (in.lastInsert[i].Load() > 0 || st.BacklogBytes == 0) {
			in.alert.ok(store.HubAlertIngestStopped, s.name())
		}
		// The newest ts alone says little: a counter window is stamped with its start, so on a healthy panel the newest one is a
		// little over 10 minutes old whenever the next file sits in the WAL for the half second before its insert.
		switch {
		case st.BacklogBytes == 0:
			in.backlogSince[i] = stamp{}
		case in.backlogSince[i].t.IsZero():
			in.backlogSince[i] = stamp{now}
		}
		late := st.BacklogBytes > 0 && now.Sub(behind) > DelayedAfter
		switch {
		case in.stopped[i].Load() || in.paused[i].Load():
			st.State = "stopped"
		case late && now.Sub(in.backlogSince[i].t) > DelayedAfter:
			st.State = "delayed"
			in.alert.fire("warning", store.HubAlertIngestDelayed, s.name())
		case late:
			// Not known yet: the stream may only have a batch in hand. An alert an earlier process raised is left as it is.
		default:
			in.alert.ok(store.HubAlertIngestDelayed, s.name())
		}
		wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		if err := in.cfg.DB.HubIngestStateWrite(wctx, s.name(), st); err != nil {
			in.st.add("state_write_failed", 1)
		}
		cancel()
	}
}
