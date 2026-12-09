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

// statNames is every name `in.st.add` is called with, the refusal reasons of judge.go behind the "refused_" prefix, and the two streams
// behind "writer_error_". A counter added without a name here still counts, and is logged as "invalid" so that it is noticed.
var statNames = func() map[statName]bool {
	m := map[statName]bool{}
	for _, n := range []string{"block_dropped", "caps_save_failed", "checkpoint_lost", "log_batch_invalid", "log_batch_rate", "log_node_budget",
		"opening_killed", "piece_lost", "schema_waiting", "state_write_failed", "wal_append_failed", "wal_damaged_bytes", "wal_drop_failed",
		"wal_dropped_records", "wal_full", "wal_read_failed", "wal_record_corrupt", "wal_sync_failed", "writer_panic", "maps_failed",
		"writer_error_logs", "writer_error_counters"} {
		m[statName(n)] = true
	}
	for _, r := range []string{rInvalid, rPair, rDay, rNoTenant, rStatus, rLevel, rExpired, rFloor, rCeiling, rNoOpen, rSkipped} {
		m[statName("refused_"+r)] = true
	}
	return m
}()

func (n statName) Valid() bool { return statNames[n] }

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
	at   time.Time
}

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
	if !l.at.IsZero() && now.Sub(l.at) < statEvery {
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
		l.at = now
	}
}

func clampInt(v uint64) int {
	if v > math.MaxInt32 {
		return math.MaxInt32
	}
	return int(v)
}
