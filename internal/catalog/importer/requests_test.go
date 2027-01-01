package importer

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

func (r *rig) ask(kind string, params any) *store.CatalogRequest {
	r.t.Helper()
	b, err := json.Marshal(params)
	if err != nil {
		r.t.Fatal(err)
	}
	q := &store.CatalogRequest{ID: uuid.New(), Kind: kind, Params: b, State: "queued", RequestedBy: uuid.New()}
	r.db.requests = append(r.db.requests, q)
	return q
}

// heldChurn leaves a rig whose nocoin has an accepted revision and a held one (churn).
func heldChurn(t *testing.T) (*rig, *fakeRev, *fakeRev) {
	t.Helper()
	r := newRig(t, baseMap())
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 100)))
	acc := r.acceptedOf("nocoin")
	r.db.now = t0.Add(time.Hour)
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0.Add(time.Hour), hosts("b", 100)))
	held := r.heldOf("nocoin")
	if acc == nil || held == nil {
		t.Fatalf("setup: accepted %v held %v", acc, held)
	}
	return r, acc, held
}

// Accepting a held revision is the admin's decision: the old accepted one becomes previous, the held one accepted with the admin as its decider, a
// version is built from it, and the request is answered done.
func TestAcceptRequestMakesTheHeldRevisionAcceptedAndBuilds(t *testing.T) {
	r, acc, held := heldChurn(t)
	cur := currentOf(r.db)
	q := r.ask(ReqAccept, revisionParams{Revision: held.ID.String()})
	r.step()
	if q.State != "done" {
		t.Fatalf("request %s error %v", q.State, q.Error)
	}
	if held.State != revAccepted || held.DecidedBy != q.RequestedBy {
		t.Errorf("held row: state %s decided_by %v", held.State, held.DecidedBy)
	}
	if acc.State != revPrevious {
		t.Errorf("the old accepted row is %s", acc.State)
	}
	if currentOf(r.db) == cur {
		t.Errorf("no version was built from the accepted revision")
	}
}

// A second accept of the same revision finds it no longer held, and says so instead of doing it twice.
func TestAcceptOfARevisionThatIsNotHeldFails(t *testing.T) {
	r, acc, _ := heldChurn(t)
	q := r.ask(ReqAccept, revisionParams{Revision: acc.ID.String()})
	r.step()
	if q.State != "failed" || q.Error == nil || *q.Error != errRevisionState {
		t.Fatalf("request %s error %v", q.State, q.Error)
	}
}

func TestRejectThenReopen(t *testing.T) {
	r, acc, held := heldChurn(t)
	q := r.ask(ReqReject, revisionParams{Revision: held.ID.String()})
	r.step()
	if q.State != "done" || held.State != revRejected || held.body != nil {
		t.Fatalf("reject: request %s, row %s, body kept %v", q.State, held.State, held.body != nil)
	}
	if acc.State != revAccepted {
		t.Errorf("a reject touched the accepted revision")
	}
	// The same bytes arriving again are rejected for good; a reopen is what lets them through the checks once more.
	r.db.sources["nocoin"].ETag = ptr("v1")
	q2 := r.ask(ReqReopen, revisionParams{Revision: held.ID.String()})
	r.step()
	if q2.State != "done" {
		t.Fatalf("reopen: %s %v", q2.State, q2.Error)
	}
	if r.db.sources["nocoin"].ETag != nil {
		t.Errorf("the validator survived the reopen, so the body would not be fetched again")
	}
	for _, x := range r.db.revs {
		if x.ID == held.ID {
			t.Errorf("the rejected row is still there")
		}
	}
}

func TestReopenOfAHeldRevisionFails(t *testing.T) {
	r, _, held := heldChurn(t)
	q := r.ask(ReqReopen, revisionParams{Revision: held.ID.String()})
	r.step()
	if q.State != "failed" || q.Error == nil || *q.Error != errRevisionState {
		t.Fatalf("request %s error %v", q.State, q.Error)
	}
}

func TestUnknownRequestKindAndBadParamsAreAnswered(t *testing.T) {
	r := newRig(t, baseMap())
	q1 := r.ask("frobnicate", struct{}{})
	q2 := r.ask(ReqAccept, map[string]string{"revision": "not-a-uuid"})
	r.step()
	for _, q := range []*store.CatalogRequest{q1, q2} {
		if q.State != "failed" || q.Error == nil || *q.Error != errBadRequest {
			t.Errorf("%s: %s %v", q.Kind, q.State, q.Error)
		}
	}
}

// A request left running by a worker that died is failed `interrupted` when the next worker takes the lease, so the admin's page does not wait for it.
func TestRunningRequestIsInterruptedAtStart(t *testing.T) {
	r := newRig(t, baseMap())
	q := r.ask(ReqRebuild, struct{}{})
	q.State = "running"
	r.step()
	if q.State != "failed" || q.Error == nil || *q.Error != "interrupted" {
		t.Fatalf("request %s error %v", q.State, q.Error)
	}
}

func TestRestoreWithNothingToRestoreIsAnswered(t *testing.T) {
	r := newRig(t, baseMap())
	r.step()
	res, err := r.cat.Importer(source.ClassFilters).Rollback(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome() != updates.OutcomeHeld || res.Reason() != "nothing_to_restore" {
		t.Fatalf("outcome %v reason %q", res.Outcome(), res.Reason())
	}
}

func ptr[T any](v T) *T { return &v }
