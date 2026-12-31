// Package hubtel is the hub's intake of what nodes report (p4-nodes 5.3, 5.4, 5.7 L6 and L10, 5.8): the Heartbeat fields
// written every 30 s, quarantine rows, the clock-skew alert, ReportActivity and its hourly write,
// LearnedIP and the free part of UploadCounters.
//
// Rules this package keeps, each where it is cheapest to see:
//
//   - The reader of a Control stream never waits on Postgres (L10). Offer only counts, compares and queues; every database
//     write runs on a goroutine of this package, on the telemetry pool or the outside pool it was given (5.7).
//   - Every message is judged by the pair rule before any write (R18): a report from a node outside the Endpoint's current
//     pair, or its previous pair within 24 h of a change, is dropped and counted. The pairs come from a Directory, which is
//     the hub's log view (5.5); without one nothing is accepted.
//   - A tenant write is in the tenant the store's own lookup gave for the row, never one a node sent.
//   - What an outside party can cause (LearnedIP) has a queue of 256 per node and is worked at 20 a second
//     per node at most; beyond that it is dropped and counted.
package hubtel

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubalert"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubctl"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hublimit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

type unit string

const (
	unitBeat     unit = "hub_tel_beat"
	unitActivity unit = "hub_tel_activity"
	unitOutside  unit = "hub_tel_outside"
	unitAlert    unit = "hub_tel_alert"
	unitQuar     unit = "hub_tel_quarantine"
	unitUpload   unit = "hub_tel_upload"
	// unitConfigStates writes Heartbeat.xray_configs (11).
	unitConfigStates unit = "hub_tel_xray_states"
	unitCoverage     unit = "hub_tel_coverage"
)

func (u unit) Valid() bool {
	switch u {
	case unitBeat, unitActivity, unitOutside, unitAlert, unitQuar, unitUpload, unitConfigStates, unitCoverage:
		return true
	}
	return false
}

// The numbers of 5.3, 5.4 and 5.7 (D31).
const (
	// BeatEvery is the least time between two writes of one node's Heartbeat fields.
	BeatEvery = 30 * time.Second
	// QuarantinePerHour caps the quarantine rows one node adds in an hour.
	QuarantinePerHour = 60
	// SkewLimit is how far a node's clock may differ from the hub's before the alert (SC 18 item 6).
	SkewLimit = 2 * time.Second
	// ActivityWriteEvery is the least time between two writes of one activity key (Plan activity_heartbeat).
	ActivityWriteEvery = time.Hour
	// ActivityBatchEvery is the least time between two ActivityBatches of one node; ActivityBatchEntries the most entries in one.
	ActivityBatchEvery   = 30 * time.Second
	ActivityBatchEntries = 200_000
	// ActivityKeysPerNode and ActivityKeysTotal bound the keys held in memory.
	ActivityKeysPerNode = 500_000
	ActivityKeysTotal   = 2_000_000
	// OutsideQueue is the queue of messages an outside party can cause, per node, and OutsideRate the most the hub works a second.
	OutsideQueue = 256
	OutsideRate  = 20
	// LearnPerMinute is the rate of LearnedIP for one Endpoint.
	LearnPerMinute = 10
	// QuarantineQueue is the hub-wide queue of reports waiting for their row.
	QuarantineQueue = 1024
	// UploadIdle ends an upload stream that carried nothing for this long, so a stream nobody uses frees its slot (5.8).
	UploadIdle = 15 * time.Minute

	// SkewClearAfter is how long a node's clock must stay within SkewLimit before its clock alert ends, and SkewReraise the least time
	// between two raises for one node: a clock that sits on the limit and jitters across it is one alert, not a row for each crossing.
	SkewClearAfter = time.Minute
	SkewReraise    = 5 * time.Minute

	writeTimeout = 10 * time.Second
	// resolveTimeout bounds one resolution in the alert writer (see write).
	resolveTimeout = 3 * time.Second
)

// Store interfaces: each is what the pool it is given may be asked (5.7), so a component cannot reach another pool.

// Alerter raises an alert (telemetry pool).
type Alerter interface {
	HubAlert(ctx context.Context, severity string, kind store.HubAlertKind, params map[string]string) error
}

// TelemetryStore is the telemetry pool's work: Heartbeat fields, quarantine rows, every alert, activity and counters.
type TelemetryStore interface {
	Alerter
	HubWriteBeat(ctx context.Context, node uuid.UUID, in store.HubBeat) error
	HubQuarantineAdd(ctx context.Context, node uuid.UUID, seq uint64, item, reason string) (inserted bool, nodes int, err error)
	// HubCutReport, HubCutRows, HubCutClose and HubCutAlertsClose are the cut Endpoints (cut.go).
	HubCutReport(ctx context.Context, node, endpoint uuid.UUID, seq uint64, reason string) (store.HubCutOutcome, error)
	HubCutRows(ctx context.Context) ([]store.HubCutRow, error)
	HubCutClose(ctx context.Context, node, endpoint uuid.UUID) error
	HubCutAlertsClose(ctx context.Context) (int, error)
	HubEndpointTenants(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]uuid.UUID, error)
	HubActivityWrite(ctx context.Context, tenant uuid.UUID, items []store.HubActivityItem) (store.HubActivityResult, error)
	HubFreeCounters(ctx context.Context, node uuid.UUID, batch uint64, bucket int64, items []store.HubFreeItem) (bool, error)
	// HubActivityLossy marks Endpoints whose activity may be short of rows (5.5), and HubCoverageCheck counts a clean hour check.
	HubActivityLossy(ctx context.Context, tenant uuid.UUID, endpoints []uuid.UUID) error
	HubCoverageCheck(ctx context.Context, at time.Time) error
}

// OutsideStore is the outside pool's work: what an outside party can cause.
type OutsideStore interface {
	HubEndpointTenants(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]uuid.UUID, error)
	HubLearnIP(ctx context.Context, tenant uuid.UUID, in store.HubLearn) (store.HubLearnOutcome, error)
}

// BlockOutsideStore is what the outside pool may also be asked for P4b (10.3, 10.5): the stored root of an account, and a request typed
// on a block page. *store.Store has both; a store that has not drops what asks for them, and counts it.
type BlockOutsideStore interface {
	HubBlockRootCert(ctx context.Context, tenant uuid.UUID) (der, spki []byte, found bool, err error)
	HubUnblockAdd(ctx context.Context, tenant uuid.UUID, in store.HubUnblock) (store.HubUnblockOutcome, error)
}

// BlockKeys answers a node's ask for a block page intermediate (10.3). Send signs it under the stored root der of the account,
// seals it to the node and queues it on the node's stream. A nil BlockKeys serves none (a hub with no block_root_key).
type BlockKeys interface {
	// Present is whether der is the root of this account under the key the hub holds now: a row of another block_root_key waits
	// for its pass and gets no intermediate meanwhile, since the chain would not verify.
	Present(tenant uuid.UUID, spki []byte) bool
	Send(ctx context.Context, node, tenant uuid.UUID, rootDER []byte) error
}

// Directory is the hub's log view as the pair rule and the client cap need it (5.5).
type Directory interface {
	// Allowed says whether node may report for the Endpoint at now: it is in the Endpoint's current pair, or in its previous
	// pair within 24 h of a change. An Endpoint the view does not know is not allowed.
	Allowed(endpoint, node uuid.UUID, now time.Time) bool
	// AllowedNow is Allowed without the 24 h memory of a previous pair: the node is in the Endpoint's current pair. A block page key is
	// issued under this rule (10.3), because a node that has been moved off the Endpoint has no use for it.
	AllowedNow(endpoint, node uuid.UUID) bool
	// ClientCap is client_cap of the Endpoint's latest record in the log view; ok is false when there is none.
	ClientCap(endpoint uuid.UUID) (cap uint32, ok bool)
	// PairNodes are the nodes in a pair and not revoked, whose activity streams a coverage check needs open (5.5).
	PairNodes() []uuid.UUID
}

// Ingest is what the uploads hand a sealed or lost counters batch and a log batch to (P5 5.2). Nil answers UploadLogs with Unimplemented and
// a sealed or lost counters batch with FULL, as before P5.
type Ingest interface {
	Logs(ctx context.Context, node uuid.UUID, b *telemetryv1.LogBatch) *telemetryv1.Ack
	Counters(ctx context.Context, node uuid.UUID, b *telemetryv1.CountersBatch) *telemetryv1.Ack
}

// Config is what a Telemetry is built from.
type Config struct {
	Trackers  *hubctl.Trackers
	Store     TelemetryStore
	Outside   OutsideStore
	Directory Directory
	Ingest    Ingest
	Now       func() time.Time
	Log       *slog.Logger

	// BlockKeys answers BlockKeyRequest (10.3); nil answers none.
	BlockKeys BlockKeys

	// Ready says Directory holds a membership to judge an upload by (p4-nodes 5.5). Nil is always ready.
	Ready func() bool

	// Live lists the nodes of the hub's latest membership (not revoked), and known is false while none is loaded. The alerts of a node
	// that is not in it are not raised and are ended (p4b.go nodeLive). Nil means every node is live.
	Live func() (nodes []uuid.UUID, known bool)

	// CatalogReleased is the number of the current catalogue version, and known is false until the hub has read it (hubcatalog.Index.Released). Nil means
	// none is known: no node lags (catalog_node_lag).
	CatalogReleased func() (version uint64, known bool)

	// FreeOn says free DNS is switched on, for the alert of the version re-check (SC 5.2b). Nil means never: no alert is raised.
	FreeOn func() bool

	// Head is the highest entry of the panel's log that the hub has read, and known is false until it has read one (hubroll.Roll.Latest). A Heartbeat above it
	// raises node_ahead_of_log (p7-admin-ops 9.8). Nil means no node is judged.
	Head func() (seq uint64, known bool)

	// Tunables for tests; zero takes the values above.
	BeatTick, ActivityTick, CoverageTick time.Duration
	CutTick                              time.Duration
	KeysPerNode, KeysTotal               int
}

// Stats are the counters of what was dropped and what was written, by name. Tests and the hub's log read them.
type Stats map[string]uint64

type counter struct{ n atomic.Uint64 }

func (c *counter) add() { c.n.Add(1) }

// Telemetry is the intake. Build it with New and start it with Run.
type Telemetry struct {
	cfg Config

	// Drops, by cause (5.3, 5.4, 5.7). Every drop is counted, none is silent.
	dropBeatSkew, dropQuarCap, dropQuarFull                               counter
	dropCutForeign, dropCutWrite, dropCutHeldFull, wroteCuts, closedCuts  counter // cut.go
	dropBatchInvalid, dropBatchRate, dropBatchSize                        counter
	dropPair, dropKeyCap, dropClientCap, dropNoRecord, dropNoTenant       counter
	dropLearnProto, dropLearnRate, dropLearnCap                           counter
	dropOutsideRate, dropOutsideFull                                      counter
	dropBlockKey, dropUnblock, dropUnblockCap, wroteUnblock, sentBlockKey counter
	dropCountersPart, dropCountersItems, dropCountersRate                 counter
	wroteBeats, wroteActivity, wroteLearned, wroteFree                    counter
	unknownFault                                                          counter // a Heartbeat fault this shared does not define (G-XG-32)
	unknownBundle                                                         counter // a bundles item, a root zone state or a node_upgrade state this shared does not define (SH14-r1-3, P7 C2)

	alerts alertQ

	// The warning of a resolution that failed is written at most once a minute and says how many it left out (HA-r2-5). Only the alert
	// writer touches these two, so they have no lock.
	resolveWarned  stamp
	resolveSkipped int

	mu           sync.Mutex
	lastBeat     map[uuid.UUID]stamp  // when each node's fields were last written
	lastP4b      map[uuid.UUID]string // p4bKey of the last write of each node
	p4b          *p4bState
	skewed       map[uuid.UUID]*skewState
	skewOpen     *hubalert.Open // the end of a clock alert: a node within SkewLimit for SkewClearAfter
	outdatedOpen *hubalert.Open // the end of a node_outdated_free alert: the node reports a D82 version
	spoolOpen    *hubalert.Open // the end of a node_spool_dropping alert: SpoolCalmBeats Heartbeats whose count did not rise
	aheadOpen    *hubalert.Open // the end of a node_ahead_of_log alert: the node's applied_seq is not above the log's head
	quar         map[uuid.UUID]*hourWindow
	quarQ        quarQueue
	// heard is, for each node, since when its Heartbeats have come without a gap (cut.go). Only quarLoop touches it.
	heard map[uuid.UUID]stamp
	// held is, for each node, the report of each cut Endpoint that waits for a view to judge it (cut.go). Only quarLoop touches it.
	held    map[uuid.UUID]map[uuid.UUID]quarReq
	batchAt map[uuid.UUID]stamp // last accepted ActivityBatch of each node

	act     *activity
	out     *outside
	uploads *uploadSlots
	counts  *hublimit.Keyed // UploadCounters batches per node

	// lossy and droppedMore are the loss of activity (5.5). spoolRows is the last spool_dropped_rows of each node's Heartbeat, for its alert.
	lossyMu     sync.Mutex
	lossy       lossyMarks
	droppedMore atomic.Bool
	spoolRows   map[uuid.UUID]uint64
	spoolCalm   map[uuid.UUID]int // Heartbeats in a row, for each node, whose count did not rise (capped at SpoolCalmBeats)
}

// stamp, alertQ, quarQueue and wakeCh are named types because a struct that holds a mutex and a time.Time or a channel reads to
// the cache lint as a hand-written cache; none of these is a cache of outside state.
//
// t is when the hub acted; heard is, for lastBeat, the arrival time of the Heartbeat that the write carried.
type stamp struct{ t, heard time.Time }

type (
	alertQ    chan alertReq
	quarQueue chan quarReq
)

type alertReq struct {
	severity string
	kind     store.HubAlertKind
	params   map[string]string
	// resolve makes the request an end of the open alert of kind and key, not a raise. It goes through the same queue so that a raise and
	// the resolution that follows it reach the database in the order they were asked.
	resolve bool
	key     string
	// failed is called by the writer when a resolution or a raise did not reach the database, so the caller asks for it again at its next look.
	failed func()
}

// New makes a Telemetry. The store, the trackers and the clock are required; a nil Directory accepts no report that needs a
// pair (fail closed), and a nil Outside drops what an outside party causes.
func New(cfg Config) *Telemetry {
	if cfg.BeatTick <= 0 {
		cfg.BeatTick = 5 * time.Second
	}
	if cfg.ActivityTick <= 0 {
		cfg.ActivityTick = 10 * time.Second
	}
	if cfg.CoverageTick <= 0 {
		cfg.CoverageTick = CoverageEvery
	}
	if cfg.CutTick <= 0 {
		cfg.CutTick = CutEvery
	}
	if cfg.KeysPerNode <= 0 {
		cfg.KeysPerNode = ActivityKeysPerNode
	}
	if cfg.KeysTotal <= 0 {
		cfg.KeysTotal = ActivityKeysTotal
	}
	t := &Telemetry{
		cfg:       cfg,
		alerts:    make(alertQ, 64),
		lastBeat:  make(map[uuid.UUID]stamp),
		lastP4b:   make(map[uuid.UUID]string),
		skewed:    make(map[uuid.UUID]*skewState),
		quar:      make(map[uuid.UUID]*hourWindow),
		held:      make(map[uuid.UUID]map[uuid.UUID]quarReq),
		quarQ:     make(quarQueue, QuarantineQueue),
		batchAt:   make(map[uuid.UUID]stamp),
		spoolRows: make(map[uuid.UUID]uint64),
		spoolCalm: make(map[uuid.UUID]int),
		uploads:   newUploadSlots(),
		counts:    hublimit.NewKeyed(1, 4, cfg.Now),
	}
	t.skewOpen = hubalert.NewOpen(store.HubAlertNodeClockSkew, t.Resolve, cfg.Now)
	t.outdatedOpen = hubalert.NewOpen(store.HubAlertNodeOutdatedFree, t.Resolve, cfg.Now)
	t.spoolOpen = hubalert.NewOpen(store.HubAlertNodeSpoolDropping, t.Resolve, cfg.Now)
	t.aheadOpen = hubalert.NewOpen(store.HubAlertNodeAheadOfLog, t.Resolve, cfg.Now)
	t.p4b = newP4bState(t)
	t.act = newActivity(t)
	t.out = newOutside(t)
	return t
}

// Run starts the writers and returns when ctx ends and they have stopped.
func (t *Telemetry) Run(ctx context.Context) {
	var wg sync.WaitGroup
	start := func(u unit, fn func(context.Context)) {
		wg.Add(1)
		safego.Go(t.cfg.Log, u, func() { defer wg.Done(); fn(ctx) })
	}
	start(unitBeat, t.beatLoop)
	start(unitAlert, t.alertLoop)
	start(unitConfigStates, t.stateLoop)
	start(unitQuar, t.quarLoop)
	start(unitActivity, t.act.loop)
	start(unitCoverage, t.coverageLoop)
	for range 2 { // the outside pool has two connections
		start(unitOutside, t.out.worker)
	}
	wg.Wait()
}

// Stats is a snapshot of every counter.
func (t *Telemetry) Stats() Stats {
	return Stats{
		"drop_beat_skew": t.dropBeatSkew.n.Load(), "drop_quarantine_cap": t.dropQuarCap.n.Load(), "drop_quarantine_full": t.dropQuarFull.n.Load(),
		"drop_cut_foreign": t.dropCutForeign.n.Load(), "drop_cut_write": t.dropCutWrite.n.Load(), "wrote_cuts": t.wroteCuts.n.Load(), "closed_cuts": t.closedCuts.n.Load(),
		"drop_cut_held_full": t.dropCutHeldFull.n.Load(),
		"drop_batch_invalid": t.dropBatchInvalid.n.Load(), "drop_batch_rate": t.dropBatchRate.n.Load(), "drop_batch_size": t.dropBatchSize.n.Load(),
		"drop_pair": t.dropPair.n.Load(), "drop_key_cap": t.dropKeyCap.n.Load(), "drop_client_cap": t.dropClientCap.n.Load(),
		"drop_no_record": t.dropNoRecord.n.Load(), "drop_no_tenant": t.dropNoTenant.n.Load(),
		"drop_learn_proto": t.dropLearnProto.n.Load(), "drop_learn_rate": t.dropLearnRate.n.Load(), "drop_learn_cap": t.dropLearnCap.n.Load(),
		"drop_outside_rate": t.dropOutsideRate.n.Load(), "drop_outside_full": t.dropOutsideFull.n.Load(),
		"drop_block_key": t.dropBlockKey.n.Load(), "drop_unblock": t.dropUnblock.n.Load(), "drop_unblock_cap": t.dropUnblockCap.n.Load(),
		"wrote_unblock": t.wroteUnblock.n.Load(), "sent_block_key": t.sentBlockKey.n.Load(),
		"drop_counters_part": t.dropCountersPart.n.Load(), "drop_counters_items": t.dropCountersItems.n.Load(), "drop_counters_rate": t.dropCountersRate.n.Load(),
		"wrote_beats": t.wroteBeats.n.Load(), "wrote_activity": t.wroteActivity.n.Load(), "wrote_learned": t.wroteLearned.n.Load(),
		"wrote_free": t.wroteFree.n.Load(), "unknown_fault": t.unknownFault.n.Load(), "unknown_bundle": t.unknownBundle.n.Load(),
	}
}

// Offer is hubctl.Intake: every NodeMessage of a Control stream that passed validation. It does not block and touches no
// database. Heartbeats are already in the trackers; here only the clock is compared.
func (t *Telemetry) Offer(node uuid.UUID, m *hubv1.NodeMessage) {
	switch b := m.Body.(type) {
	case *hubv1.NodeMessage_Heartbeat:
		t.skew(node, b.Heartbeat)
		t.outdated(node, b.Heartbeat)
		t.ahead(node, b.Heartbeat)
		t.p4bBeat(node, b.Heartbeat)
		t.p6Beat(b.Heartbeat)
		t.p7Beat(b.Heartbeat)
		t.spoolDropping(node, b.Heartbeat)
	case *hubv1.NodeMessage_QuarantineReport:
		t.quarantineOffer(node, b.QuarantineReport)
	case *hubv1.NodeMessage_LearnedIp:
		t.out.offer(node, outMsg{learn: b.LearnedIp})
	case *hubv1.NodeMessage_BlockKeyRequest:
		// What an outside party can cause (a visitor to a blocked name makes the node ask), so it goes through the L10 queue of 256 and
		// the 20 a second of the outside pool, like LearnedIP (5.7, 10.3).
		t.out.offer(node, outMsg{key: b.BlockKeyRequest})
	case *hubv1.NodeMessage_BlockUnblockRequest:
		t.out.offer(node, outMsg{unblock: b.BlockUnblockRequest})
	}
}

// raise queues an alert for the alert writer and says whether the queue took it. A full queue drops it: a caller that keeps state for
// the alert sets that state only when this says true, so its next look asks again (the alert is keyed, so asking twice is one row).
func (t *Telemetry) raise(sev string, kind store.HubAlertKind, params map[string]string, failed func()) bool {
	select {
	case t.alerts <- alertReq{severity: sev, kind: kind, params: params, failed: failed}:
		return true
	default:
		return false
	}
}

func (t *Telemetry) alertLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case a := <-t.alerts:
			t.write(ctx, a)
		}
	}
}

// write does one request of the alert writer: an insert, or the end of an open alert. A resolution is tried once, with a shorter
// timeout than an insert: the writer is the one goroutine every raise waits behind, so a database that hangs must not hold it for
// several tries. The caller is told when it failed (failed) and asks again at its next look, which costs the writer nothing until then.
func (t *Telemetry) write(ctx context.Context, a alertReq) {
	if a.resolve && store.HubAlertIsNodeKind(a.kind) {
		// P4b's kinds end through node_alert_close, which takes the node's id and closes these kinds only (migration 0105).
		c, ok := t.cfg.Store.(store.HubNodeAlertCloser)
		node, err := uuid.Parse(a.key)
		if !ok || err != nil {
			return
		}
		wctx, cancel := context.WithTimeout(ctx, resolveTimeout)
		_, cerr := c.HubAlertClose(wctx, string(a.kind), node)
		cancel()
		if cerr != nil {
			if a.failed != nil && ctx.Err() == nil {
				a.failed()
			}
			t.warnResolveFailed()
		}
		return
	}
	if a.resolve {
		r, ok := t.cfg.Store.(store.HubAlertResolver)
		if !ok {
			return
		}
		wctx, cancel := context.WithTimeout(ctx, resolveTimeout)
		_, err := r.HubAlertResolve(wctx, a.kind, a.key)
		cancel()
		if err != nil {
			if a.failed != nil && ctx.Err() == nil {
				a.failed()
			}
			t.warnResolveFailed()
		}
		return
	}
	wctx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	if err := t.cfg.Store.HubAlert(wctx, a.severity, a.kind, a.params); err != nil {
		if a.failed != nil && ctx.Err() == nil {
			a.failed() // the caller's state says "raised": it clears it so the next look raises again
		}
		if t.cfg.Log != nil {
			t.cfg.Log.Warn("hub alert not written")
		}
	}
}

// resolveWarnEvery is the least time between two warnings of a failed resolution.
const resolveWarnEvery = time.Minute

// warnResolveFailed writes the warning of a failed resolution once a minute with the number of the others since the last line. The
// line carries no kind, key or error text: a database that refuses connections would otherwise fill the journal with copies of it,
// one for each node and kind that asks (hubalert.RetryAfter bounds the asking, this bounds what is written when many keys fail together).
func (t *Telemetry) warnResolveFailed() {
	if t.cfg.Log == nil {
		return
	}
	now := t.cfg.Now()
	if !t.resolveWarned.t.IsZero() && now.Sub(t.resolveWarned.t) < resolveWarnEvery {
		t.resolveSkipped++
		return
	}
	t.cfg.Log.Warn("hub alert not resolved", logattr.Int("left_out", t.resolveSkipped))
	t.resolveWarned.t = now
	t.resolveSkipped = 0
}

// Resolve queues the end of the open alert of a kind and a key (params.key) for the same writer, and says whether the queue took it.
// A condition that is over calls it once; hubalert.Open asks again at the next look when it was refused or when failed was called.
func (t *Telemetry) Resolve(kind store.HubAlertKind, key string, failed func()) bool {
	select {
	case t.alerts <- alertReq{kind: kind, key: key, resolve: true, failed: failed}:
		return true
	default:
		return false
	}
}

// Raise queues an alert for the telemetry pool's one alert writer. The failover loop and the revocation keeper raise through it,
// so every alert insert of the hub goes through the one queue of 64 (5.7). It says whether the queue took the alert.
func (t *Telemetry) Raise(sev string, kind store.HubAlertKind, params map[string]string) bool {
	return t.raise(sev, kind, params, nil)
}

// RaiseNoted is Raise for a caller that keeps state because the queue took the alert: when the writer's insert then fails (the
// database blinked, the timeout ran out) failed is called once, from the writer goroutine, and the caller clears that state so its
// next look raises again. Without it a raise lost after the queue took it would never be asked again while the condition lasts, and
// the resolve that later finds no row would end nothing (HA-r1-2). The caller's own damping bounds how often it asks.
func (t *Telemetry) RaiseNoted(sev string, kind store.HubAlertKind, params map[string]string, failed func()) bool {
	return t.raise(sev, kind, params, failed)
}
