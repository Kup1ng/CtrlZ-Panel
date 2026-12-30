package hubingest

import (
	"log/slog"
	"sync"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
)

// faultOp names the ClickHouse call that failed. It is a closed set so a log line can carry it (rule closed-values-in-logs).
type faultOp string

const (
	opGate           faultOp = "schema_version" // the gate of 5.4: SELECT of the migration version
	opSchemaBehind   faultOp = "schema_behind"  // ClickHouse answered, but the migrations have not reached SchemaVersionNeeded
	opDisk           faultOp = "disk_free"      // the read of system.disks of the 10 s state loop
	opInsertLogs     faultOp = "insert_logs"
	opInsertCounters faultOp = "insert_counters"
)

func (o faultOp) Valid() bool {
	switch o {
	case opGate, opSchemaBehind, opDisk, opInsertLogs, opInsertCounters:
		return true
	}
	return false
}

func insertOp(s streamKind) faultOp {
	if s == streamCounters {
		return opInsertCounters
	}
	return opInsertLogs
}

// faultEvery is the least time between two lines of one error class of one call.
const faultEvery = time.Minute

// faultLog writes what a failing ClickHouse call is, without ever being silent and without being a stream. Until it was added a hub whose
// ClickHouse refused its password waited at the gate for hours and said nothing (the first line of a class comes at once, the next at
// most a minute later, and one line says it works again). A line carries the call, the error class, the ClickHouse exception code and
// its name and a count, never the error text: that can hold a user name, an address or a statement.
type faultLog struct {
	log *slog.Logger
	now func() time.Time
	mu  sync.Mutex
	ops map[faultOp]*faultRun
}

type faultKey struct {
	class logattr.ErrClass
	code  int
}

type faultLine struct {
	at      time.Time
	skipped int
}

// faultRun is the failures of one call since it last worked.
type faultRun struct {
	fails int
	lines map[faultKey]*faultLine
}

func newFaultLog(log *slog.Logger, now func() time.Time) *faultLog {
	return &faultLog{log: log, now: now, ops: map[faultOp]*faultRun{}}
}

// failed counts one failure of op and writes its line when this class has none within a minute. It returns the failures in a row.
func (f *faultLog) failed(op faultOp, err error) int {
	class, code, name := faultOf(err)
	f.mu.Lock()
	defer f.mu.Unlock()
	run := f.ops[op]
	if run == nil {
		run = &faultRun{lines: map[faultKey]*faultLine{}}
		f.ops[op] = run
	}
	run.fails++
	k := faultKey{class, code}
	ln := run.lines[k]
	now := f.now()
	if ln != nil && now.Sub(ln.at) < faultEvery {
		ln.skipped++
		return run.fails
	}
	left := 0
	if ln == nil {
		ln = &faultLine{}
		run.lines[k] = ln
	} else {
		left = ln.skipped
	}
	ln.at, ln.skipped = now, 0
	if f.log != nil {
		f.log.Warn("hub ingest: a ClickHouse call failed", logattr.Enum("op", op), logattr.Enum("error_class", class),
			logattr.Int("ch_code", code), logattr.Enum("ch_name", name), logattr.Int("failures", run.fails), logattr.Int("left_out", left))
	}
	return run.fails
}

// ok says the call worked; a call that had been failing writes the one line of its recovery.
func (f *faultLog) ok(op faultOp) {
	f.mu.Lock()
	run := f.ops[op]
	delete(f.ops, op)
	f.mu.Unlock()
	if run != nil && f.log != nil {
		f.log.Info("hub ingest: a ClickHouse call works again", logattr.Enum("op", op), logattr.Int("failures", run.fails))
	}
}
