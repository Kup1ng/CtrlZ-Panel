package hubctl

import (
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
)

// The journal lines of a Control stream (p4-nodes 7.3): one when it opens and one when it closes, with the node's id and the class of
// the reason and nothing else (no address, no certificate, no error text). A node that reconnects every second would otherwise
// write two lines a second for ever, so each kind of line is written at most once a minute for each node and says how many it left
// out since the last one; the counts of the hub's other signals are not touched by it.

// endReason is the class of why a stream ended: a closed list, so the line carries no text from the peer.
type endReason string

const (
	reasonNodeClosed  endReason = "node_closed"   // the node's side ended or broke the stream
	reasonNoHeartbeat endReason = "no_heartbeat"  // 60 s with no Heartbeat (5.8)
	reasonNoFirstBeat endReason = "no_first_beat" // no first Heartbeat in the time a new stream has
	reasonReplaced    endReason = "replaced"      // a newer stream of the same node took its place
	reasonQueueFull   endReason = "queue_full"    // the node did not take its bytes (L9)
	reasonSendFailed  endReason = "send_failed"   // a write to the node failed
	reasonEnded       endReason = "ended"         // the hub ended it: a revocation, a recheck or a shutdown
)

// Valid reports membership of the list.
func (r endReason) Valid() bool {
	switch r {
	case reasonNodeClosed, reasonNoHeartbeat, reasonNoFirstBeat, reasonReplaced, reasonQueueFull, reasonSendFailed, reasonEnded:
		return true
	}
	return false
}

const (
	// streamLogEvery is the least time between two lines of one kind for one node.
	streamLogEvery = time.Minute
	// streamLogKeep is how many nodes' marks are kept before the old ones are dropped; the nodes are the operator's few, so this is
	// a bound and not a working size.
	streamLogKeep = 1024
)

type streamMark struct {
	openAt, closeAt     stamp
	openSkip, closeSkip int
}

type streamLog struct {
	mu   sync.Mutex
	node map[uuid.UUID]*streamMark
	log  *slog.Logger
	now  func() time.Time
}

func newStreamLog(log *slog.Logger, now func() time.Time) *streamLog {
	return &streamLog{node: make(map[uuid.UUID]*streamMark), log: log, now: now}
}

// mark returns the node's marks, dropping the ones that have been quiet for ten minutes when the map has grown past the bound.
// The caller holds the lock.
func (l *streamLog) mark(node uuid.UUID, now time.Time) *streamMark {
	m := l.node[node]
	if m == nil {
		if len(l.node) >= streamLogKeep {
			for k, v := range l.node {
				if now.Sub(v.openAt.t) > 10*time.Minute && now.Sub(v.closeAt.t) > 10*time.Minute {
					delete(l.node, k)
				}
			}
		}
		m = &streamMark{}
		l.node[node] = m
	}
	return m
}

func (l *streamLog) opened(node uuid.UUID) {
	if l == nil || l.log == nil {
		return
	}
	now := l.now()
	l.mu.Lock()
	m := l.mark(node, now)
	if !m.openAt.t.IsZero() && now.Sub(m.openAt.t) < streamLogEvery {
		m.openSkip++
		l.mu.Unlock()
		return
	}
	skipped := m.openSkip
	m.openAt, m.openSkip = stamp{now}, 0
	l.mu.Unlock()
	l.log.Info("node stream opened", logattr.ID("node", node), logattr.Int("left_out", skipped))
}

func (l *streamLog) closed(node uuid.UUID, why endReason, lasted time.Duration) {
	if l == nil || l.log == nil {
		return
	}
	now := l.now()
	l.mu.Lock()
	m := l.mark(node, now)
	if !m.closeAt.t.IsZero() && now.Sub(m.closeAt.t) < streamLogEvery {
		m.closeSkip++
		l.mu.Unlock()
		return
	}
	skipped := m.closeSkip
	m.closeAt, m.closeSkip = stamp{now}, 0
	l.mu.Unlock()
	l.log.Info("node stream closed", logattr.ID("node", node), logattr.Enum("reason", why), logattr.Duration("lasted", lasted), logattr.Int("left_out", skipped))
}
