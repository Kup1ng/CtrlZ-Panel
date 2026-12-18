package importer

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// fakeGeoip records what the catalogue's request code hands to the geoip importer.
type fakeGeoip struct {
	accepted, rejected []uuid.UUID
	res                updates.Result
	err                error
}

func (f *fakeGeoip) Accept(_ context.Context, id, _ uuid.UUID) (updates.Result, error) {
	f.accepted = append(f.accepted, id)
	return f.res, f.err
}

func (f *fakeGeoip) Reject(_ context.Context, id, _ uuid.UUID) error {
	f.rejected = append(f.rejected, id)
	return f.err
}

func (r *rig) putRev(source, state string, reasons []string, licence string) *fakeRev {
	rev := &fakeRev{CatalogRevision: store.CatalogRevision{ID: uuid.New(), SourceID: source, SHA256: []byte(uuid.NewString()), State: state, Reasons: reasons, FetchedAt: t0}}
	if licence != "" {
		rev.LicenceText = &licence
	}
	r.db.revs = append(r.db.revs, rev)
	return rev
}

// A held revision of the geoip class belongs to the geoip importer (p6-catalog 10.2.1 item 9). The catalogue's own accept would mark it accepted and
// demote the active month while its three rows stayed inactive; its reject would drop raw files of another layout; its reopen would delete the row
// the geoip_versions rows still name.
func TestRequestsOfAGeoipRevisionGoToTheGeoipImporter(t *testing.T) {
	r := newRig(t, baseMap())
	ctx := context.Background()
	by := uuid.New()
	active := r.putRev("dbip", revAccepted, nil, "")
	held := r.putRev("dbip", revHeld, []string{"size"}, "")
	g := &fakeGeoip{res: updates.Activated(7)}
	r.cat.SetGeoipDecider(g)

	if code, err := r.cat.decideRevision(ctx, ReqAccept, held.ID, by); err != nil || code != "" {
		t.Fatalf("accept: %q %v", code, err)
	}
	if len(g.accepted) != 1 || g.accepted[0] != held.ID {
		t.Fatalf("the geoip importer was asked to accept %v, want the held revision", g.accepted)
	}
	if held.State != revHeld || active.State != revAccepted {
		t.Errorf("the catalogue changed the states itself: held %s, active %s", held.State, active.State)
	}
	if code, err := r.cat.decideRevision(ctx, ReqReject, held.ID, by); err != nil || code != "" || len(g.rejected) != 1 || held.State != revHeld {
		t.Fatalf("reject: %q %v, rejected %v, state %s", code, err, g.rejected, held.State)
	}

	// Its answers become the codes of the request.
	g.res = updates.Failed(updates.CodeFilesMissing)
	if code, _ := r.cat.decideRevision(ctx, ReqAccept, held.ID, by); code != errFilesMissing {
		t.Errorf("files missing: %q", code)
	}
	g.res = updates.Failed(updates.CodeImportFailed)
	if code, _ := r.cat.decideRevision(ctx, ReqAccept, held.ID, by); code != errBuildFailed {
		t.Errorf("a publish that failed: %q", code)
	}
	g.err = ErrRevisionState
	if code, err := r.cat.decideRevision(ctx, ReqAccept, held.ID, by); err != nil || code != errRevisionState {
		t.Errorf("a revision that is not held: %q %v", code, err)
	}
	g.err = errors.New("db down")
	if _, err := r.cat.decideRevision(ctx, ReqReject, held.ID, by); err == nil {
		t.Error("a failure of the machinery was swallowed")
	}

	// Reopen is not built for the class: the row stays.
	rej := r.putRev("dbip", revRejected, nil, "")
	if code, err := r.cat.decideRevision(ctx, ReqReopen, rej.ID, by); err != nil || code != errRevisionState {
		t.Fatalf("reopen: %q %v", code, err)
	}
	found := false
	for _, x := range r.db.revs {
		found = found || x.ID == rej.ID
	}
	if !found {
		t.Error("a reopen deleted the row of a geoip revision")
	}
}

// With no geoip importer (the worker has no GeoIP directory) a request on a geoip revision touches nothing.
func TestRequestsOfAGeoipRevisionWithNoImporterAreRefused(t *testing.T) {
	r := newRig(t, baseMap())
	active := r.putRev("dbip", revAccepted, nil, "")
	held := r.putRev("dbip", revHeld, []string{"size"}, "")
	for _, kind := range []string{ReqAccept, ReqReject, ReqReopen} {
		if code, err := r.cat.decideRevision(context.Background(), kind, held.ID, uuid.New()); err != nil || code != errRevisionState {
			t.Errorf("%s: %q %v", kind, code, err)
		}
	}
	if held.State != revHeld || active.State != revAccepted {
		t.Errorf("states changed: held %s, active %s", held.State, active.State)
	}
}

// The licence cascade of an accept (5.5) stays inside the class: a geoip month held for the same legalcode text as a filter list is not accepted
// with it, because only the geoip importer can release it.
func TestLicenceCascadeStaysInTheClass(t *testing.T) {
	r := newRig(t, baseMap())
	const text = "CC BY 4.0 legalcode"
	filter := r.putRev("nocoin", revHeld, []string{reasonLicence}, text)
	geo := r.putRev("dbip", revHeld, []string{reasonLicence}, text)
	if err := r.cat.acceptHeld(context.Background(), filter.CatalogRevision, uuid.New()); err != nil {
		t.Fatal(err)
	}
	if filter.State != revAccepted {
		t.Errorf("the filter revision is %s", filter.State)
	}
	if geo.State != revHeld {
		t.Errorf("the geoip revision is %s after the accept of a filter's: the cascade left its class", geo.State)
	}
}

// Only geoip is left out of the cascade: 5.5 says every other held revision with the same licence text is accepted with it, so a services source
// held for the text of a filters source goes with it (GEOW-r2-2). Both ids are catalogue sources of the shipped registry.
func TestLicenceCascadeStillJoinsFiltersAndServices(t *testing.T) {
	r := newRig(t, baseMap())
	const text = "MIT licence text"
	filter := r.putRev("nocoin", revHeld, []string{reasonLicence}, text)
	svc := r.putRev("bootmortis", revHeld, []string{reasonLicence}, text)
	if err := r.cat.acceptHeld(context.Background(), filter.CatalogRevision, uuid.New()); err != nil {
		t.Fatal(err)
	}
	if filter.State != revAccepted || svc.State != revAccepted {
		t.Errorf("filter %s, services %s: the accept of one must take the other with the same text", filter.State, svc.State)
	}
}

// A geoip month held while a later release has dropped dbip from sources.yaml is still a geoip month (GEOW-r3-5): the cascade must not mark it
// accepted, which would demote the active month with no rows of its own behind the new one. The class is known by the source id, not only by
// the registry, because the revision rows outlive the registry entry.
func TestLicenceCascadeLeavesAGeoipMonthWhoseSourceLeftTheRegistry(t *testing.T) {
	r := newRig(t, baseMap())
	b, err := os.ReadFile("../source/sources.yaml")
	if err != nil {
		t.Fatal(err)
	}
	from := bytes.Index(b, []byte("  - id: dbip\n"))
	to := bytes.Index(b, []byte("\n# The filter modes of the seed"))
	if from < 0 || to < from {
		t.Fatal("the registry has no dbip entry in the expected shape")
	}
	without, err := source.Parse(append(append([]byte{}, b[:from]...), b[to:]...))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := without.Get(source.GeoIPSourceID); ok {
		t.Fatal("the registry still announces dbip")
	}
	r.cat.cfg.Reg = without

	const text = "CC BY 4.0 legalcode"
	filter := r.putRev("nocoin", revHeld, []string{reasonLicence}, text)
	active := r.putRev(source.GeoIPSourceID, revAccepted, nil, "")
	geo := r.putRev(source.GeoIPSourceID, revHeld, []string{reasonLicence}, text)
	if err := r.cat.acceptHeld(context.Background(), filter.CatalogRevision, uuid.New()); err != nil {
		t.Fatal(err)
	}
	if geo.State != revHeld || active.State != revAccepted {
		t.Errorf("geoip held %s, geoip active %s: the cascade reached a month of a source the registry no longer lists", geo.State, active.State)
	}
}
