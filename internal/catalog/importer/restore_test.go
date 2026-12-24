package importer

import (
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/closed"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// A staged row found at start is a build that died: it becomes failed and its report says it crashed, so nothing ever serves it and the next build does not
// confuse it with a refusal.
func TestStagedVersionAtStartIsFailedAsCrashed(t *testing.T) {
	r := newRig(t, baseMap())
	r.step()
	r.db.versions[999] = &store.CatalogVersion{Version: 999, State: "staged", Trigger: TriggerSchedule, Inputs: []byte(`{}`), Report: []byte(`{}`), CreatedAt: t0}
	r.step()
	v := r.db.versions[999]
	if v == nil || v.State != "failed" || !strings.Contains(string(v.Report), `"crashed":true`) {
		t.Fatalf("version 999: %+v", v)
	}
	if r.db.alertOpen(AlertBuildFailed, closed.NewKey(scopeBuild)) {
		t.Errorf("one crash raised catalog_build_failed; only the second with the same inputs does")
	}
}

// The release of a version that the compiler then fails leaves a restore owed, and the next beat pays it before anything else: the source goes back to the
// revision of the good version, the bad one is rejected, a version of trigger `restore` is built, and `catalog_restored` is raised (6.5).
func TestOwedRestorePutsTheGoodRevisionBack(t *testing.T) {
	r := newRig(t, baseMap())
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 100)))
	good := r.acceptedOf("nocoin")
	r.db.now = t0.Add(time.Hour)
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0.Add(time.Hour), hosts("a", 95)+hosts("b", 5)))
	bad := r.acceptedOf("nocoin")
	if bad == nil || bad.ID == good.ID {
		t.Fatalf("setup: the second revision was not accepted")
	}
	var badV, goodV int64
	for v, row := range r.db.versions {
		switch row.State {
		case "current":
			badV = v
		case "previous":
			goodV = v
		}
	}
	// What the compiler's failure does to the pair (C1): the bad one is failed, the previous is current again.
	r.db.versions[badV].State = "failed"
	r.db.versions[goodV].State = "current"

	r.db.now = t0.Add(2 * time.Hour)
	r.step()

	if good.State != revAccepted || bad.State != revRejected {
		t.Fatalf("good %s, bad %s", good.State, bad.State)
	}
	cur := currentOf(r.db)
	if cur == 0 || r.db.versions[cur].Trigger != TriggerRestore {
		t.Fatalf("current %d, trigger %q", cur, r.db.versions[cur].Trigger)
	}
	if !r.db.alertOpen(AlertRestored, closed.NewKey(scopeRelease)) {
		t.Errorf("catalog_restored was not raised")
	}
	// Paying it twice would reject the good revision too: a second beat must find nothing owed.
	n := len(r.db.versions)
	r.db.now = t0.Add(4 * time.Hour)
	r.cat.lastHourly.Store(0)
	r.step()
	if len(r.db.versions) != n || good.State != revAccepted {
		t.Errorf("a second beat changed things: %d versions, good %s", len(r.db.versions), good.State)
	}
}

// The first crash of a build is retried once with the same inputs and the same trigger; the second is not retried, and says so by the alert.
func TestCrashedBuildIsRetriedOnceWithItsTrigger(t *testing.T) {
	r := newRig(t, baseMap())
	r.step() // version 1, base only
	// A build with new inputs that died: nocoin was accepted, a staged row was written, and the process went away.
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 60)))
	first := currentOf(r.db)
	// Take the release back out: the version is staged again, as the crash left it.
	r.db.versions[first].State = "staged"
	r.db.versions[first].Trigger = TriggerAdmin
	prev := r.db.versions
	for _, v := range prev {
		if v.State == "previous" {
			v.State = "current"
		}
	}
	r.db.now = t0.Add(time.Hour)
	r.step()
	if v := r.db.versions[first]; v.State != "failed" || !strings.Contains(string(v.Report), `"crashed":true`) {
		t.Fatalf("the staged version: %v", v != nil)
	}
	cur := currentOf(r.db)
	if cur == 0 || cur == first || r.db.versions[cur].Trigger != TriggerAdmin {
		t.Fatalf("the retry: current %d (staged one %d), trigger %q", cur, first, r.db.versions[cur].Trigger)
	}
}
