package hubingest

import (
	"log/slog"
	"math"
	"sort"
	"sync"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
)

// statName is a counter of Ingest.Stats as a log line may name it. The set is closed (rule closed-values-in-logs): a counter is made
// in code, never from a node's or a tenant's text, and a name off this list would be logged as "invalid" and not as itself.
type statName string

// The names below are every name `in.st.add` is called with, the refusal reasons of judge.go behind the "refused_" prefix, and the two
// streams behind "writer_error_". A counter added without a name here still counts, and is logged as "invalid" so that it is noticed.
// They are constants and Valid is a switch, not a map built at start-up, so the set is closed in the code and holds no package state.
const (
	statBlockDropped        statName = "block_dropped"
	statCapsSaveFailed      statName = "caps_save_failed"
	statCheckpointLost      statName = "checkpoint_lost"
	statCutsSweepFailed     statName = "cuts_sweep_failed"
	statCutsWriteFailed     statName = "cuts_write_failed"
	statLogBatchInvalid     statName = "log_batch_invalid"
	statLogBatchRate        statName = "log_batch_rate"
	statLogNodeBudget       statName = "log_node_budget"
	statOpeningKilled       statName = "opening_killed"
	statPieceLost           statName = "piece_lost"
	statPieceRejudged       statName = "piece_rejudged"
	statSchemaWaiting       statName = "schema_waiting"
	statStateWriteFailed    statName = "state_write_failed"
	statWalAppendFailed     statName = "wal_append_failed"
	statWalDamagedBytes     statName = "wal_damaged_bytes"
	statWalDropFailed       statName = "wal_drop_failed"
	statWalDroppedRecords   statName = "wal_dropped_records"
	statWalFull             statName = "wal_full"
	statWalReadFailed       statName = "wal_read_failed"
	statWalRecordCorrupt    statName = "wal_record_corrupt"
	statWalSyncFailed       statName = "wal_sync_failed"
	statWriterPanic         statName = "writer_panic"
	statMapsFailed          statName = "maps_failed"
	statWriterErrorLogs     statName = "writer_error_logs"
	statWriterErrorCounters statName = "writer_error_counters"
	statRefusedInvalid      statName = "refused_" + rInvalid
	statRefusedPair         statName = "refused_" + rPair
	statRefusedDay          statName = "refused_" + rDay
	statRefusedNoTenant     statName = "refused_" + rNoTenant
	statRefusedStatus       statName = "refused_" + rStatus
	statRefusedLevel        statName = "refused_" + rLevel
	statRefusedExpired      statName = "refused_" + rExpired
	statRefusedFloor        statName = "refused_" + rFloor
	statRefusedCeiling      statName = "refused_" + rCeiling
	statRefusedNoOpen       statName = "refused_" + rNoOpen
	statRefusedSkipped      statName = "refused_" + rSkipped
)

func (n statName) Valid() bool {
	switch n {
	case statBlockDropped, statCapsSaveFailed, statCheckpointLost, statCutsSweepFailed, statCutsWriteFailed,
		statLogBatchInvalid, statLogBatchRate, statLogNodeBudget,
		statOpeningKilled, statPieceLost, statPieceRejudged, statSchemaWaiting,
		statStateWriteFailed, statWalAppendFailed, statWalDamagedBytes,
		statWalDropFailed, statWalDroppedRecords, statWalFull,
		statWalReadFailed, statWalRecordCorrupt, statWalSyncFailed,
		statWriterPanic, statMapsFailed, statWriterErrorLogs,
		statWriterErrorCounters, statRefusedInvalid, statRefusedPair,
		statRefusedDay, statRefusedNoTenant, statRefusedStatus,
		statRefusedLevel, statRefusedExpired, statRefusedFloor,
		statRefusedCeiling, statRefusedNoOpen, statRefusedSkipped:
		return true
	}
	return false
}

// statEvery is the least time between two rounds of lines. The state loop runs every 10 s; a flood of refused rows must not be a line
// every tick.
const statEvery = time.Minute

// statLog writes what the counters of Ingest.Stats gained since it last wrote. Until it was added the refusals of a hub that was sent
// rows for an Endpoint outside the node's pair, or a flood over a ceiling, left no trace at all: the rows are not stored, and the counters
// had no reader. A line carries the counter's name, how much it gained and its total, never a tenant, an Endpoint, a node or a domain.
type statLog struct {
	log  *slog.Logger
	now  func() time.Time
	mu   sync.Mutex
	last map[string]uint64
	// mark is a record apart from the struct that holds the mutex: a lock-guarded map with a time.Time beside it is the shape of a
	// hand-written cache of outside state, which this is not (the lint on that shape names the split).
	mark statMark
}

// statMark is when lines were last written.
type statMark struct{ at time.Time }

func newStatLog(log *slog.Logger, now func() time.Time) *statLog {
	return &statLog{log: log, now: now, last: map[string]uint64{}}
}

// write logs the counters that rose, at most once in statEvery. A counter that fell (the charges of a piece that is judged again are taken back)
// moves its mark down without a line, so that the count made again is not taken for a rise it never had.
func (l *statLog) write(cur map[string]uint64) {
	if l == nil || l.log == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if !l.mark.at.IsZero() && now.Sub(l.mark.at) < statEvery {
		return
	}
	names := make([]string, 0, len(cur))
	for k := range cur {
		names = append(names, k)
	}
	sort.Strings(names)
	wrote := false
	for _, k := range names {
		v, was := cur[k], l.last[k]
		if v < was {
			l.last[k] = v
			continue
		}
		if v == was {
			continue
		}
		l.last[k] = v
		wrote = true
		l.log.Warn("hub ingest: a counter rose", logattr.Enum("counter", statName(k)), logattr.Int("added", clampInt(v-was)), logattr.Int("total", clampInt(v)))
	}
	if wrote {
		l.mark.at = now
	}
}

func clampInt(v uint64) int {
	if v > math.MaxInt32 {
		return math.MaxInt32
	}
	return int(v)
}
