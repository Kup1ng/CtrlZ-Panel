package hubingest

import (
	"context"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubalert"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hublimit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubwal"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The limits of 5.1 (D31): for each node 20 log batches, 50,000 rows and 16 MiB a second, each with a burst of 4 s.
const (
	LogBatchesPerSec = 20
	LogRowsPerSec    = 50_000
	LogBytesPerSec   = 16 << 20
	limitBurstSecs   = 4
	// MinFreeFraction is the part of the filesystem that stays free: 10 percent (5.3).
	MinFreeFraction = 0.10
	// SyncEvery is the group fsync's tick (5.2).
	SyncEvery = 20 * time.Millisecond
)

// stats counts what happened by name; nothing here carries a tenant, a name or a node id.
type stats struct {
	mu sync.Mutex
	m  map[string]uint64
}

func (s *stats) add(k string, n uint64) {
	s.mu.Lock()
	if s.m == nil {
		s.m = map[string]uint64{}
	}
	s.m[k] += n
	s.mu.Unlock()
}

// sub takes back a count that was made for work that is done again; it never goes below zero.
func (s *stats) sub(k string, n uint64) {
	s.mu.Lock()
	s.m[k] -= min(n, s.m[k])
	s.mu.Unlock()
}

func (s *stats) snapshot() map[string]uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]uint64, len(s.m))
	for k, v := range s.m {
		out[k] = v
	}
	return out
}

// alerter raises an alert at most once in Every for one kind and key, so a condition that holds for hours is one row and not a stream
// of inserts (the alerts table also holds one open row for a kind and key).
//
// The kinds in open are the ones that describe a state which ends by itself (ingest_stopped, ingest_delayed, clickhouse_disk,
// hub_wal_full, node_log_budget): the caller says ok when the state is over and the alerter asks hub_alert_close to end the row (migration
// 0120). node_spool_dropping ends too, but its Heartbeats are in hubtel, which follows it. The other kinds are records of a loss and stay
// open until an admin acknowledges them.
type alerter struct {
	raise func(sev string, kind store.HubAlertKind, params map[string]string) bool
	now   func() time.Time
	every time.Duration
	open  map[store.HubAlertKind]*hubalert.Open // built once and never changed, so it is read without the lock
	mu    sync.Mutex
	last  map[string]time.Time
}

// newAlerter makes the alerter of the ingest. A nil resolve follows nothing: the alerts then stay open as they did before 0120, which is
// the answer for a hub with no telemetry pool and for a test double that only raises.
func newAlerter(raise func(string, store.HubAlertKind, map[string]string) bool, resolve hubalert.Resolve, now func() time.Time) *alerter {
	a := &alerter{raise: raise, now: now, every: time.Hour, open: map[store.HubAlertKind]*hubalert.Open{}}
	for _, k := range []store.HubAlertKind{store.HubAlertIngestStopped, store.HubAlertIngestDelayed, store.HubAlertClickHouseDisk, store.HubAlertWALFull, store.HubAlertNodeLogBudget} {
		a.open[k] = hubalert.NewOpen(k, resolve, now)
	}
	return a
}

func (a *alerter) fire(sev string, kind store.HubAlertKind, key string) {
	if a == nil || a.raise == nil {
		return
	}
	k := string(kind) + "/" + key
	a.mu.Lock()
	if a.last == nil {
		a.last = map[string]time.Time{}
	}
	now := a.now()
	if t, ok := a.last[k]; ok && now.Sub(t) < a.every {
		a.mu.Unlock()
		return
	}
	a.last[k] = now
	a.mu.Unlock()
	var notRaised func()
	if o := a.open[kind]; o != nil {
		notRaised = o.Raising(key)
	}
	params := map[string]string{"key": key}
	if kind == store.HubAlertIngestRefusedAfterRestore {
		params["node_id"] = key // the page names the node by it
	}
	if !a.raise(sev, kind, params) {
		a.mu.Lock()
		delete(a.last, k) // the queue refused it: ask again at the next look
		a.mu.Unlock()
		if notRaised != nil {
			notRaised()
		}
	}
}

// owes says whether ok for kind and key would ask for a resolution now, so a caller whose proof of the end costs a statfs pays it only then.
func (a *alerter) owes(kind store.HubAlertKind, key string) bool {
	if a == nil {
		return false
	}
	o := a.open[kind]
	return o != nil && o.Owes(key)
}

// ok says the state of kind for key does not hold now. It ends the open alert of a kind that has an end, and it forgets the hourly wait
// of fire, so the next time the state begins it is raised at once: an alert that was just ended must not hold back the one that follows.
// The first call for a key after a start also ends what an earlier process left open (hubalert.Open.Good). A kind with no end does nothing.
func (a *alerter) ok(kind store.HubAlertKind, key string) {
	if a == nil {
		return
	}
	o := a.open[kind]
	if o == nil {
		return
	}
	a.mu.Lock()
	delete(a.last, string(kind)+"/"+key)
	a.mu.Unlock()
	o.Good(key)
}

func ackOf(id uint64, durable bool, refused telemetryv1.AckRefusal) *telemetryv1.Ack {
	return &telemetryv1.Ack{BatchId: id, Durable: durable, Refused: refused}
}

// Logs is UploadLogs' handling of one batch (5.2): validate, limits, dedupe ring, append to the node's log WAL, group fsync, then
// Ack{durable}. The batch is stored sealed and is not opened here, so no content of a batch can stop the intake. A nil answer is never
// returned: every batch is answered, so a node's in-flight window moves.
func (in *Ingest) Logs(ctx context.Context, node uuid.UUID, b *telemetryv1.LogBatch) *telemetryv1.Ack {
	now := in.cfg.Now()
	if err := wire.ValidateTelemetryMessage(b, now.Unix()); err != nil {
		in.st.add("log_batch_invalid", 1)
		return ackOf(b.GetBatchId(), false, telemetryv1.AckRefusal_ACK_REFUSAL_INVALID)
	}
	key := node.String()
	if !in.limBatches.Allow(key) || !in.limRows.AllowN(key, float64(b.Count)) || !in.limBytes.AllowN(key, float64(len(b.Sealed))) {
		in.st.add("log_batch_rate", 1)
		return ackOf(b.BatchId, false, telemetryv1.AckRefusal_ACK_REFUSAL_RATE)
	}
	raw, err := proto.Marshal(b)
	if err != nil {
		return ackOf(b.BatchId, false, telemetryv1.AckRefusal_ACK_REFUSAL_INVALID)
	}
	ns, err := in.logs.open(node, true)
	if err != nil {
		return ackOf(b.BatchId, false, telemetryv1.AckRefusal_ACK_REFUSAL_FULL)
	}
	return in.append(ctx, ns, in.logs.root, kindLogs, b.BatchId, raw, func() bool {
		// The day budget is charged after the ring has said the batch is new: a resend costs nothing.
		if !in.caps.intakeBudget(node, now, int(b.Count), len(b.Sealed), in.diskLow.Load()) {
			in.st.add("log_node_budget", 1)
			in.alert.fire("warning", store.HubAlertNodeLogBudget, key)
			return false
		}
		// A batch that fits ends the alert only when the node was not turned away today: the end of this kind is the new day. A node that
		// has not been refused also closes the row an earlier process left (the first look of hubalert.Open).
		if !in.caps.budgetRefused(node) {
			in.alert.ok(store.HubAlertNodeLogBudget, key)
		}
		return true
	}, func() { in.caps.refund(node, int(b.Count), len(b.Sealed)) })
}

// Counters is the handling of one sealed or lost batch (5.2), which hubtel has already validated with the free part's rules. The node's
// own pace (4.5) and hubtel's limiter keep it below any rate; the WAL quota of 512 MiB is its bound.
func (in *Ingest) Counters(ctx context.Context, node uuid.UUID, b *telemetryv1.CountersBatch) *telemetryv1.Ack {
	raw, err := proto.Marshal(b)
	if err != nil {
		return ackOf(b.BatchId, false, telemetryv1.AckRefusal_ACK_REFUSAL_INVALID)
	}
	ns, err := in.counters.open(node, true)
	if err != nil {
		return ackOf(b.BatchId, false, telemetryv1.AckRefusal_ACK_REFUSAL_FULL)
	}
	return in.append(ctx, ns, in.counters.root, kindCounter, b.BatchId, raw, nil, nil)
}

// append is the common tail: the ring, the budget, the quota, the append, the fsync. charge says whether the batch fits the day budget
// (nil for none) and undo gives it back when the WAL then refuses.
func (in *Ingest) append(ctx context.Context, ns *nodeStream, root string, kind hubwal.Kind, id uint64, raw []byte, charge func() bool, undo func()) *telemetryv1.Ack {
	ns.mu.Lock()
	if e := ns.ring.get(id); e != nil {
		// A resend: not appended again, and answered like the first one, durable once the fsync that covers it is done.
		ns.mu.Unlock()
		return in.answer(ctx, e)
	}
	if charge != nil && !charge() {
		ns.mu.Unlock()
		return ackOf(id, false, telemetryv1.AckRefusal_ACK_REFUSAL_FULL)
	}
	refuse := func() *telemetryv1.Ack {
		if undo != nil {
			undo()
		}
		return ackOf(id, false, telemetryv1.AckRefusal_ACK_REFUSAL_FULL)
	}
	if ns.log.Size()+int64(len(raw)) > ns.quota || in.cfg.DiskFree(root) < MinFreeFraction {
		ns.mu.Unlock()
		in.st.add("wal_full", 1)
		in.alert.fire("warning", store.HubAlertWALFull, ns.node.String())
		return refuse()
	}
	tk, err := ns.log.Append(kind, in.cfg.Now().Unix(), raw)
	if err != nil {
		ns.mu.Unlock()
		in.st.add("wal_append_failed", 1)
		in.alert.fire("warning", store.HubAlertWALFull, ns.node.String())
		return refuse()
	}
	e := &ringEntry{id: id, done: make(chan struct{})}
	ns.ring.add(e)
	ns.mu.Unlock()
	in.wake(kind)
	// The entry settles when the fsync that covers it has finished, whether or not this stream is still there to hear it, so a resend on
	// a new stream finds its answer.
	safego.Go(in.cfg.Log, unitSettle, func() {
		err := <-tk
		ns.mu.Lock()
		if err != nil {
			ns.ring.remove(e) // cut from the ring with the record, so the node resends a new batch
		} else {
			e.ok = true
			// The end of hub_wal_full waits for the fsync: a disk that takes writes and fails every fsync would otherwise end the alert at each
			// append and raise it again at the next failure, a closed row and a new one for every batch of the node.
			in.walRecovered(ns, kind)
		}
		close(e.done)
		ns.mu.Unlock()
		if err != nil {
			in.st.add("wal_sync_failed", 1)
			in.alert.fire("warning", store.HubAlertWALFull, ns.node.String())
			if undo != nil {
				undo()
			}
		}
	})
	return in.answer(ctx, e)
}

// walRecovered ends hub_wal_full for the node when an append has just been made durable and the node's other stream would take one too: the
// alert is keyed by the node and raised by either stream, so it is over only when neither is full. The check is paid only when an end is
// owed (hubalert.Open.Owes), not at every append. The caller holds ns.mu.
func (in *Ingest) walRecovered(ns *nodeStream, kind hubwal.Kind) {
	key := ns.node.String()
	if !in.alert.owes(store.HubAlertWALFull, key) {
		return
	}
	own, other := in.logs, in.counters
	if kind != kindLogs {
		own, other = in.counters, in.logs
	}
	if !in.walAccepts(ns, own.root) {
		return
	}
	if o := other.get(ns.node); o != nil && !in.walAccepts(o, other.root) {
		return
	}
	in.alert.ok(store.HubAlertWALFull, key)
}

// walCloseFraction is how far under its quota a WAL must be to count as taking appends again, so a stream that sits at the quota and
// takes a small batch now and then is one alert and not a row for each.
const walCloseFraction = 0.9

// walCloseFreeMargin is the free space above the floor that ends the alert, for the same reason as walCloseFraction: the batch that is
// taken at 10.0 percent free puts the disk back under the floor, and the next refusal would open a new row.
const walCloseFreeMargin = 0.03

// walAccepts says whether a stream is clear of both of the refusals of append: its quota and the free floor of its disk.
func (in *Ingest) walAccepts(ns *nodeStream, root string) bool {
	return float64(ns.log.Size()) < float64(ns.quota)*walCloseFraction && walDiskClear(in.cfg.DiskFree(root))
}

// walDiskClear says whether a free fraction is far enough above the floor to end hub_wal_full (the disk half of walAccepts).
func walDiskClear(free float64) bool { return free >= MinFreeFraction+walCloseFreeMargin }

// answer waits for the fsync of an entry and says what the node is told. A nil answer means the stream ended first.
func (in *Ingest) answer(ctx context.Context, e *ringEntry) *telemetryv1.Ack {
	select {
	case <-e.done:
	case <-ctx.Done():
		return nil
	}
	if e.ok {
		return ackOf(e.id, true, telemetryv1.AckRefusal_ACK_REFUSAL_UNSPECIFIED)
	}
	return ackOf(e.id, false, telemetryv1.AckRefusal_ACK_REFUSAL_FULL)
}

// Ingest is the hub's analytics intake and writer: the limits, the WALs, the judging and the inserts. Build it with New and run it
// with Run.
type Ingest struct {
	cfg Config

	st    stats
	alert *alerter

	limBatches, limRows, limBytes *hublimit.Keyed

	logs, counters *walSet
	caps           *caps
	cp             *checkpoint
	codec          *codec

	diskLow atomic.Bool // the ClickHouse disk is under 20 percent free (5.4)
	diskPct atomic.Int32
	// gate is true once the ClickHouse migrations have reached the version the writer needs (A1-r3-3).
	gate atomic.Bool

	wakeLogs, wakeCounters wakeSig

	// The opening of a batch (5.4): one at a time over both streams, with the file `opening` for the position of the one in hand.
	openMu   sync.Mutex
	ops      *openers
	openFile *os.File

	// gateAt is when the schema version was last asked for, in unix nanoseconds (0 before the first ask). It is an atomic and not a mutex
	// so that no lock is held across the call to ClickHouse: the writer that wins the compare-and-swap asks, the other waits its turn.
	gateAt atomic.Int64
	// gateTries is the failed asks in a row (an error of ClickHouse, not an old version), and gateStopped is whether they raised
	// ingest_stopped, so that the first good answer ends the state it set.
	gateTries   atomic.Int32
	gateStopped atomic.Bool
	// faults writes what a failing ClickHouse call is, at a limited rate.
	faults *faultLog
	// statLog writes what the counters of Stats gained, at most once a minute (T405-r1-1).
	statLog *statLog

	// paused is true while the log stream waits for disk, stopped while a stream's inserts keep failing, and newest, lastInsert and judging
	// are the newest ts, the last insert and the maps_at of the piece being judged. All are kept for each stream (index 0 logs, 1
	// counters), so one stream's success never clears the other's state in analytics_ingest_state.
	paused, stopped    [2]atomic.Bool
	newest, lastInsert [2]atomic.Int64
	judging            [2]atomic.Int64
	// stages is where the time of the pieces goes (stages.go). It times nothing until the load harness gives it a clock.
	stages stageTimes
	// started is when this process built the Ingest: a stream that has inserted nothing since is as late as the time it has had a
	// backlog (5.5 delayed), which the in-memory newest ts cannot say after a start.
	started stamp
	// backlogSince is the first look at which the stream's WAL held something, of the looks since it was last empty. The state loop
	// alone reads and writes it.
	backlogSince [2]stamp
}
