package hubfail_test

import (
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The failover decisions inform and are born resolved (store.HubAlert writes resolved_at in the same INSERT): no condition ends them
// and the hub holds no UPDATE, so as open rows they would pile up for ever and the open list would stop meaning "needs action".
// Fails if: an info event goes back to being an open row, or an alert that asks for a look (flapping, a withdrawal, a changed CA)
// or one a condition ends is made an event and so can never be seen as open.
func TestFailoverEventsAreBornResolvedAndTheRestStayOpen(t *testing.T) {
	events := []store.HubAlertKind{store.HubAlertFailMembership, store.HubAlertFailFailback, store.HubAlertFailHold,
		store.HubAlertFailRelease, store.HubAlertFailForceFailback}
	for _, k := range events {
		if !store.HubAlertIsEvent(k) {
			t.Errorf("%s is an event and should be written resolved", k)
		}
	}
	open := []store.HubAlertKind{store.HubAlertFailWithdrawal, store.HubAlertFailWithdrawalResolve, store.HubAlertFailFlapping,
		store.HubAlertFailNotDecided, store.HubAlertNodeCannotResolve, store.HubAlertZoneCAReissued, store.HubAlertNodeCAChanged,
		store.HubAlertZoneInvalid, store.HubAlertNodeClockSkew, store.HubAlertQuarantineTwoNodes, store.HubAlertRevocationPending,
		store.HubAlertWildcardUnusable, store.HubAlertNTSLeafWritten, store.HubAlertNodeStreamLost}
	for _, k := range open {
		if store.HubAlertIsEvent(k) {
			t.Errorf("%s needs a look or is ended by a condition and must stay an open row", k)
		}
	}
}
