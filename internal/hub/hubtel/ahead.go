package hubtel

import (
	"strconv"

	"github.com/google/uuid"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// ahead raises node_ahead_of_log (critical, one open row for each node) when a Heartbeat's applied_seq is above the head of the panel's log, and ends
// it at the first Heartbeat that is not (p7-admin-ops 9.8).
//
// How that happens: a restore brings back a log that is older than what a node applied, and the compiler starts the new log above a floor that is the greatest head the
// restore knows. A node whose head the restore did not know (a node enrolled after the facts, or one that is down while the facts are taken) can still be above it.
// Nothing here moves the node backwards: its applied_seq is never lowered, and the hub never feeds it an entry below it (the entries it asks for are the ones
// after its own). The alert is the only effect; it tells the operator that the log and a node disagree, which no later automatic step can settle.
//
// Head is the highest entry the hub has read from the log, and known is false until the hub has read it, and while the log is empty (a restore's log
// restart is wanted): no node is judged then, because a head of zero would call every node ahead.
func (t *Telemetry) ahead(node uuid.UUID, h *hubv1.Heartbeat) {
	if t.cfg.Head == nil {
		return
	}
	head, known := t.cfg.Head()
	key := node.String()
	if !known || h.AppliedSeq <= head {
		t.aheadOpen.Good(key)
		return
	}
	if t.aheadOpen.Raised(key) {
		return
	}
	// Bad before the raise, as outdated does: the writer may fail the insert before this goroutine runs again, and its note must find the state.
	notRaised := t.aheadOpen.Raising(key)
	params := map[string]string{
		"key": key, "node_id": key,
		"applied_seq": strconv.FormatUint(h.AppliedSeq, 10), "head": strconv.FormatUint(head, 10),
	}
	if !t.raise("critical", store.HubAlertNodeAheadOfLog, params, notRaised) {
		notRaised()
	}
}
