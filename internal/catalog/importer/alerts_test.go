package importer

import (
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/closed"
)

func srcKey(id string) closed.Key { return closed.NewKey(closed.ID(AlertID(id))) }

// A revision held for a person raises catalog_change_held for its source, and the alert goes when the person decides (6.6): an alert that never closes is
// noise, and one that never opens hides the held revision.
func TestHeldRevisionRaisesAndClosesItsAlert(t *testing.T) {
	r, _, held := heldChurn(t)
	if !r.db.alertOpen(AlertChangeHeld, srcKey("nocoin")) {
		t.Fatalf("a held revision raised no alert")
	}
	if r.db.alertOpen(AlertChangeHeld, srcKey("hagezi/light")) {
		t.Errorf("an alert for a source that holds nothing")
	}
	r.ask(ReqReject, revisionParams{Revision: held.ID.String()})
	r.step()
	if r.db.alertOpen(AlertChangeHeld, srcKey("nocoin")) {
		t.Errorf("the alert stayed after the revision was rejected")
	}
}

func TestAlertIDIsStableAndDistinct(t *testing.T) {
	if AlertID("nocoin") != AlertID("nocoin") || AlertID("nocoin") == AlertID("hagezi/light") {
		t.Errorf("AlertID is not a function of the registry id")
	}
}
