package hubingest

import (
	"sync/atomic"
	"time"
)

// The time the writer spends in each step of its pieces, for the STAGES lines of the load harness (P5 5.4 One piece ahead item 9,
// 11.6). A drain that is under its target says nothing by its total: whether the next change is in the hub or in ClickHouse is read
// from where the milliseconds of a piece go. Nothing of it is written to a log of the hub, and without a stopwatch nothing is timed.

type stage uint8

const (
	stageRead       stage = iota // the records from the WAL, with their CRC
	stageOpen                    // the envelope decoded and the batch opened
	stageJudge                   // the rows against the rules
	stageEncode                  // the blocks to the bytes of the piece file, and their tokens
	stageWrite                   // the piece file and its fsync
	stageWait                    // the writer waiting for the piece made ahead after its own inserts
	stageCheck                   // the piece made ahead asked again before it is named
	stageCheckpoint              // both saves of the checkpoint
	stageAppend                  // the rows into the driver's columns (sink.go)
	stageSend                    // the send and ClickHouse's answer (sink.go)
	stageCount
)

// streamStages is what one stream has spent, and how many pieces it spent it on.
type streamStages struct {
	ns [stageCount]atomic.Int64
	// pieces is the pieces inserted, ahead those of them that were made while the one before inserted, and dropped the pieces made ahead
	// that were not used.
	pieces, ahead, dropped atomic.Uint64
}

type stageTimes struct {
	// clock is the stopwatch: nil but in the load harness, which sets it before Run. It is not Config.Now, which a test holds still.
	clock func() time.Time
	by    [2]streamStages
}

func (s *stageTimes) of(k streamKind) *streamStages { return &s.by[int(k)-1] }

// The three that read or write a time are also good on a nil *stageTimes: the sink has none unless the harness gave it one.
func (s *stageTimes) now() time.Time {
	if s == nil || s.clock == nil {
		return time.Time{}
	}
	return s.clock()
}

// since is how long ago from was, by the stopwatch; nothing without one.
func (s *stageTimes) since(from time.Time) time.Duration {
	if s == nil || s.clock == nil {
		return 0
	}
	return s.clock().Sub(from)
}

func (s *stageTimes) put(k streamKind, st stage, d time.Duration) {
	if s != nil {
		s.of(k).ns[st].Add(int64(d))
	}
}

func (s *stageTimes) add(k streamKind, st stage, from time.Time) { s.put(k, st, s.since(from)) }
