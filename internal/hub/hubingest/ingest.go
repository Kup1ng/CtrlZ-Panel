// Package hubingest is the hub's analytics ingest of P5 section 5: the intake of log and counter batches into a write-ahead log, the
// judging of what they hold, and the writer that inserts it into ClickHouse in order.
//
// The shape, so the files can be read in the order a batch travels:
//
//	intake.go     UploadLogs and the sealed part of UploadCounters: validate, limits, dedupe ring, WAL append, group fsync, Ack
//	walset.go     one WAL for each node and stream (package hubwal), and the ring
//	judge.go      opens a stored batch and judges each row by the rules of 5.4
//	caps.go       the ceilings and the domain arrays, with caps.bin
//	piece.go      the piece the writer cuts, its file and its blocks
//	writer.go     one writer for each stream: judge, write the piece, insert its blocks in order, move the positions
//	ahead.go      in a backlog of logs, the next piece made while the current one inserts, and asked again before it is named
//	stages.go     where the time of a piece goes, for the load harness
//	sink.go       the ClickHouse insert (clickhouse-go, native protocol)
//	state.go      analytics_ingest_state, the disk, the alerts
//
// What the package never does: it does not log a tenant, a name or an id of a tenant's data, it does not read a node's bytes outside the
// opening (one at a time, under recover, with the position written first), and it never writes a row it has not judged.
package hubingest

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/google/uuid"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	"github.com/Kup1ng/CtrlZ-Shared/spool"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubalert"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hublimit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubwal"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

type unit string

const (
	unitSettle     unit = "hub_ingest_settle"
	unitLogs       unit = "hub_ingest_logs"
	unitCounter    unit = "hub_ingest_counters"
	unitSync       unit = "hub_ingest_sync"
	unitState      unit = "hub_ingest_state"
	unitMaps       unit = "hub_ingest_maps"
	unitCaps       unit = "hub_ingest_caps"
	unitOpen       unit = "hub_ingest_open"
	unitWriterPass unit = "hub_ingest_pass"
	unitAhead      unit = "hub_ingest_ahead"
)

func (u unit) Valid() bool {
	switch u {
	case unitSettle, unitLogs, unitCounter, unitSync, unitState, unitMaps, unitCaps, unitOpen, unitWriterPass, unitAhead:
		return true
	}
	return false
}

// Directory is the hub's log view as the ingest needs it (5.4): the pair rule, the level in force, and whether a node is in a pair at
// all. hubview.View is the one implementation.
type Directory interface {
	Allowed(endpoint, node uuid.UUID, now time.Time) bool
	NodeInPair(node uuid.UUID, now time.Time) bool
	Level(endpoint uuid.UUID, clientHash []byte) (level commonv1.AnalyticsLevel, ok bool)
	TopLevel(endpoint uuid.UUID) (level commonv1.AnalyticsLevel, ok bool)
	// Restarted is when a restore wrote the log anew, while that is recent: see judge.beforeRestore.
	Restarted(now time.Time) (at time.Time, recent bool)
}

// Sink is ClickHouse as the writer uses it.
type Sink interface {
	// Insert writes one block as one INSERT with the given deduplication token.
	Insert(ctx context.Context, b *block, token string) error
	// DiskFreePct is the lowest percent free of the disks the tables live on.
	DiskFreePct(ctx context.Context) (int, error)
	// SchemaVersion is the highest ClickHouse migration applied.
	SchemaVersion(ctx context.Context) (int64, error)
	// IsDataError says whether an error is about the block's own data (5.4), the only kind that can drop it.
	IsDataError(err error) bool
}

// StreamState is one row of analytics_ingest_state.
type StreamState struct {
	NewestTS     time.Time
	LastInsertAt time.Time
	BacklogBytes int64
	State        string // ok, delayed, stopped
	JudgedFrom   time.Time
	DiskFreePct  int
}

// DB is the ingest pool's Postgres work: the state rows, the gaps and the cut days. The maps come through Source.
type DB interface {
	HubIngestStateWrite(ctx context.Context, stream string, s store.HubIngestState) error
	HubGapsAdd(ctx context.Context, node uuid.UUID, buckets []time.Time) error
	// HubLogCutsAdd marks days whose log rows were refused, and HubLogCutsSweep removes at most limit marks past 90 days (5.6).
	HubLogCutsAdd(ctx context.Context, cuts []store.HubLogCut) error
	HubLogCutsSweep(ctx context.Context, limit int) (int, error)
}

// SchemaVersionNeeded is the ClickHouse migration the writer waits for. A view rolls up a row as it is when the row is inserted, for
// good: before version 3 there is no view and the row is in no rollup (finding A1-r3-3), and before version 4 the views do not leave the
// split keys out of a row marked rowNoSplit, so the bound of SplitRollupCost would be lost for it without a sign (5.6).
const SchemaVersionNeeded = 4

// Config is what an Ingest is built from. Dir, the keys, Sink, DB, Maps, View and Now are required.
type Config struct {
	// Dir is the hub_spool volume: logs/, counters/, pieces/, checkpoint.json, caps.bin and opening live in it.
	Dir string
	// SpoolKey is the raw X25519 private key that opens batches, and SpoolKeyPrev the one before a rotation (empty when none).
	SpoolKey, SpoolKeyPrev secret.Bytes
	Sink                   Sink
	DB                     DB
	Maps                   *Holder
	View                   Directory
	// Ready says View holds a membership to judge by. Nil is always ready. While it is false nothing is judged: the log waits for its
	// restart after a restore (p4-nodes 5.5), every node would be refused by the pair rule, and the positions of the write-ahead log
	// would move past batches the hub has acknowledged.
	Ready func() bool
	Now   func() time.Time
	Log   *slog.Logger
	// Raise queues an alert on the telemetry pool's one alert writer and says whether it took it.
	Raise func(sev string, kind store.HubAlertKind, params map[string]string) bool
	// Resolve queues the end of an alert on the same writer, after the raise that opened it. Nil leaves the alerts open for an admin ack.
	Resolve hubalert.Resolve

	// LogsQuota and CountersQuota are the bytes of WAL each node may hold (5.3); zero takes 12 GiB and 512 MiB.
	LogsQuota, CountersQuota int64
	// DiskFree reads the free fraction of a WAL disk; nil takes the real statfs. A test pins it because the temp filesystem of a runner has
	// whatever space is left, and the end of hub_wal_full needs 13 percent of it (P5F-r3-2).
	DiskFree func(path string) float64

	// Tunables for tests; zero takes the numbers of 5.2 to 5.4.
	SegmentBytes   int64
	PieceRows      int
	PieceText      int
	PieceHeld      int
	PieceIdle      time.Duration
	RetryMin       time.Duration
	RetryMax       time.Duration
	StateEvery     time.Duration
	CapsEvery      time.Duration
	MaxOpeningTry  int
	DropAfterTries int
}

const (
	defLogsQuota     = 12 << 30
	defCountersQuota = 512 << 20
	// PieceRows, PieceText and PieceHeld cut a piece (5.4 step 1): 100,000 rows, or for log rows 12 MiB of escaped text or 26 MiB of
	// memory (heldBytes), else PieceIdle after the last insert. Two log pieces can be alive in a backlog (ahead.go).
	PieceRows = 100_000
	PieceText = 12 << 20
	PieceHeld = 26 << 20
	PieceIdle = 2 * time.Second
	// NodePartitions is how many partitions the records of one node may touch in one piece.
	NodePartitions = 8
	// DropAfter is how many data errors in a row drop a block; MaxOpening how many starts that died in one opening skip the record.
	DropAfter  = 30
	MaxOpening = 3
)

func (c *Config) defaults() {
	if c.DiskFree == nil {
		c.DiskFree = freeFraction
	}
	if c.LogsQuota <= 0 {
		c.LogsQuota = defLogsQuota
	}
	if c.CountersQuota <= 0 {
		c.CountersQuota = defCountersQuota
	}
	if c.PieceRows <= 0 {
		c.PieceRows = PieceRows
	}
	if c.PieceText <= 0 {
		c.PieceText = PieceText
	}
	if c.PieceHeld <= 0 {
		c.PieceHeld = PieceHeld
	}
	if c.PieceIdle <= 0 {
		c.PieceIdle = PieceIdle
	}
	if c.RetryMin <= 0 {
		c.RetryMin = time.Second
	}
	if c.RetryMax <= 0 {
		c.RetryMax = time.Minute
	}
	if c.StateEvery <= 0 {
		c.StateEvery = 10 * time.Second
	}
	if c.CapsEvery <= 0 {
		c.CapsEvery = time.Minute
	}
	if c.MaxOpeningTry <= 0 {
		c.MaxOpeningTry = MaxOpening
	}
	if c.DropAfterTries <= 0 {
		c.DropAfterTries = DropAfter
	}
}

// New builds an Ingest and recovers its disk state: the WALs, the checkpoint, the rings and the ceilings. It does not start anything.
func New(cfg Config) (*Ingest, error) {
	cfg.defaults()
	if cfg.Dir == "" || cfg.Sink == nil || cfg.DB == nil || cfg.Maps == nil || cfg.View == nil || cfg.Now == nil {
		return nil, errors.New("hubingest: Dir, Sink, DB, Maps, View and Now are required")
	}
	if o, err := spool.NewOpener(cfg.SpoolKey.Reveal()); err != nil {
		return nil, errors.New("hubingest: the spool key is not a raw X25519 private key")
	} else {
		o.Close()
	}
	if !cfg.SpoolKeyPrev.IsZero() {
		if o, err := spool.NewOpener(cfg.SpoolKeyPrev.Reveal()); err != nil {
			return nil, errors.New("hubingest: the previous spool key is not a raw X25519 private key")
		} else {
			o.Close()
		}
	}
	for _, d := range []string{cfg.Dir, join(cfg.Dir, "logs"), join(cfg.Dir, "counters"), join(cfg.Dir, "pieces")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	cd, err := newCodec()
	if err != nil {
		return nil, err
	}
	opt := hubwal.Options{SegmentBytes: cfg.SegmentBytes}
	in := &Ingest{
		cfg:          cfg,
		codec:        cd,
		logs:         newWALSet(join(cfg.Dir, "logs"), cfg.LogsQuota, opt),
		counters:     newWALSet(join(cfg.Dir, "counters"), cfg.CountersQuota, opt),
		caps:         newCaps(cfg.Now()),
		started:      stamp{cfg.Now()},
		cp:           newCheckpoint(join(cfg.Dir, "checkpoint.json")),
		wakeLogs:     make(wakeSig, 1),
		wakeCounters: make(wakeSig, 1),
		alert:        newAlerter(cfg.Raise, cfg.Resolve, cfg.Now),
		faults:       newFaultLog(cfg.Log, cfg.Now),
		statLog:      newStatLog(cfg.Log, cfg.Now),
		limBatches:   hublimit.NewKeyed(LogBatchesPerSec, LogBatchesPerSec*limitBurstSecs, cfg.Now),
		limRows:      hublimit.NewKeyed(LogRowsPerSec, LogRowsPerSec*limitBurstSecs, cfg.Now),
		limBytes:     hublimit.NewKeyed(LogBytesPerSec, LogBytesPerSec*limitBurstSecs, cfg.Now),
	}
	in.diskPct.Store(-1) // unknown until the first read of system.disks
	_ = in.caps.load(join(cfg.Dir, "caps.bin"), cfg.Now())
	if err := in.recover(); err != nil {
		return nil, err
	}
	return in, nil
}

// recover opens every WAL that is on disk, reads the checkpoint, fills the rings and finds the file `opening` a killed opening left.
func (in *Ingest) recover() error {
	haveCP := in.cp.load()
	any := false
	for _, s := range []struct {
		set    *walSet
		stream string
	}{{in.logs, "logs"}, {in.counters, "counters"}} {
		nodes, err := s.set.nodes()
		if err != nil {
			return err
		}
		for _, id := range nodes {
			ns, err := s.set.open(id, false)
			if err != nil {
				return err
			}
			any = true
			if d := ns.log.Damaged(); d > 0 {
				// Open cut records that were acknowledged (a flipped bit inside the active segment, not a torn tail): counted and alerted, with no
				// name of anything in them.
				in.st.add("wal_damaged_bytes", uint64(d))
				in.alert.fire("warning", store.HubAlertIngestWALDropped, id.String())
			}
			var pos cpPos
			in.cp.read(func(d *cpFile) {
				if n := d.Nodes[id.String()]; n != nil {
					pos = *n.of(s.stream)
				}
			})
			ns.pos = pos.Pos
			ns.seedRing(pos.Ring, pos.Pos)
		}
	}
	if !haveCP && any {
		// Each WAL is read from its oldest segment: at most one segment and one piece are stored twice, which is chosen over losing them.
		in.st.add("checkpoint_lost", 1)
		in.alert.fire("critical", store.HubAlertIngestCheckpointLost, "hub")
	}
	if !haveCP {
		// The file is written at the first start, so a later start that finds WALs and no file really has lost it. A hub that took batches
		// while ClickHouse was not ready and restarted before its first piece would otherwise raise a critical alert for nothing, each time.
		_ = in.cp.update(func(*cpFile) {})
	}
	in.noteOpening()
	return nil
}

// Stats is a snapshot of the counters, by name.
func (in *Ingest) Stats() map[string]uint64 { return in.st.snapshot() }

// Gate says whether the writer may insert: the ClickHouse migrations have reached the version the views need.
func (in *Ingest) Gate() bool { return in.gate.Load() }

func (in *Ingest) wake(kind hubwal.Kind) {
	ch := in.wakeLogs
	if kind == kindCounter {
		ch = in.wakeCounters
	}
	select {
	case ch <- struct{}{}:
	default:
	}
}

// Run starts the group fsync, the maps, the writers, the state and caps loops, and returns when ctx ends and they have stopped.
func (in *Ingest) Run(ctx context.Context) {
	var wg sync.WaitGroup
	start := func(u unit, fn func(context.Context)) {
		wg.Add(1)
		safego.Go(in.cfg.Log, u, func() { defer wg.Done(); fn(ctx) })
	}
	start(unitSync, func(c context.Context) {
		var inner sync.WaitGroup
		inner.Add(1)
		safego.Go(in.cfg.Log, unitSync, func() { defer inner.Done(); in.counters.syncLoop(c, SyncEvery) })
		in.logs.syncLoop(c, SyncEvery)
		inner.Wait()
	})
	start(unitMaps, func(c context.Context) { in.cfg.Maps.Run(c, func(error) { in.st.add("maps_failed", 1) }) })
	start(unitLogs, func(c context.Context) { in.writer(c, streamLogs) })
	start(unitCounter, func(c context.Context) { in.writer(c, streamCounters) })
	start(unitState, in.stateLoop)
	start(unitCaps, in.capsLoop)
	wg.Wait()
	in.Close()
}

// Close closes the WALs and the file `opening`. Run calls it when it returns; a caller that never ran the loops calls it itself.
func (in *Ingest) Close() {
	in.logs.closeAll()
	in.counters.closeAll()
	in.openMu.Lock()
	if in.openFile != nil {
		_ = in.openFile.Close()
		in.openFile = nil
	}
	in.openMu.Unlock()
}

func (in *Ingest) capsLoop(ctx context.Context) {
	t := time.NewTicker(in.cfg.CapsEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			_ = in.caps.save(join(in.cfg.Dir, "caps.bin"), true)
			return
		case <-t.C:
			if m := in.cfg.Maps.Current(); m != nil {
				in.caps.Prune(m.Tenants)
			}
			if err := in.caps.save(join(in.cfg.Dir, "caps.bin"), true); err != nil {
				in.st.add("caps_save_failed", 1)
			}
		}
	}
}

// wakeSig and stamp are named types because a struct that holds a mutex and a channel or a time.Time reads to the cache lint as a
// hand-written cache, which neither a wake-up signal nor the time of the last look is.
type (
	wakeSig chan struct{}
	stamp   struct{ t time.Time }
)
