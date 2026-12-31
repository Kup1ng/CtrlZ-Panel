package hubctl

import (
	"github.com/google/uuid"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// The faults of a node are kept in memory per node, from the Heartbeats of its current stream (SC 12, Heartbeat faults).
//
// The set is what the latest Heartbeat said, replaced whole at each Heartbeat, so a value the node stops reporting is gone with that
// Heartbeat (SC 12: a value stays while its condition holds). It is dropped when the stream ends and when a new stream of the node
// attaches, which covers a revoked or removed node too, since the gated read ends its stream (G2). So a fault never outlives the
// stream that reported it: a node that went quiet is not read as still failing, and a node whose fault was cleared while its stream
// was down is not read with the old value. The reader of a stream does no I/O here, only a map write under the server's lock.

// noteFaults records the faults of ss's node, unless ss is no longer the node's current stream: an older stream that is still being
// read must not put back what the new stream's attach dropped.
func (s *Server) noteFaults(ss *session, faults []hubv1.NodeFault) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessions[ss.node] != ss {
		return
	}
	if len(faults) == 0 {
		delete(s.nodeFaults, ss.node)
		return
	}
	set := make(map[hubv1.NodeFault]struct{}, len(faults))
	for _, f := range faults {
		set[f] = struct{}{}
	}
	s.nodeFaults[ss.node] = set
}

// HasFault says whether the node's current stream reports the fault in its latest Heartbeat. A node with no open stream has none.
// The answer is per node: a fault of one node says nothing of another.
func (s *Server) HasFault(node uuid.UUID, f hubv1.NodeFault) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.nodeFaults[node][f]
	return ok
}
