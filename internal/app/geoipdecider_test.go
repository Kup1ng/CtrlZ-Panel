package app_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/app"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/geoipimport"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/importer"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

type fakeGeoLifecycle struct {
	res updates.Result
	err error
}

func (fakeGeoLifecycle) Kind() updates.Kind { return signv1.Kind_KIND_GEOIP }
func (f fakeGeoLifecycle) Accept(context.Context, uuid.UUID, uuid.UUID) (updates.Result, error) {
	return f.res, f.err
}
func (f fakeGeoLifecycle) Reject(context.Context, uuid.UUID, uuid.UUID) error { return f.err }

type settleCall struct {
	version uint64
	failed  updates.Code
}

type fakeSettler struct {
	calls []settleCall
	err   error
}

func (s *fakeSettler) SettleDecided(_ context.Context, _ updates.Kind, version uint64, failed updates.Code) error {
	s.calls = append(s.calls, settleCall{version, failed})
	return s.err
}

// The decider tells the engine what a decision came to (GEOW-r3-1, GEOW-r3-4): an accept names its version; files_missing leaves the held note
// alone, because the revision is still held; a failure after the commit is settled as that failure with no version; a reject names nothing; and
// the importer's two refusals become the catalogue's revision_state without touching the class row.
func TestGeoipDeciderSettlesWhatTheDecisionCameTo(t *testing.T) {
	id, by := uuid.New(), uuid.New()
	ctx := context.Background()
	cases := []struct {
		name    string
		res     updates.Result
		err     error
		want    []settleCall
		wantErr error
	}{
		{"activated names its version", updates.Activated(7), nil, []settleCall{{7, ""}}, nil},
		{"files_missing leaves the note", updates.Failed(updates.CodeFilesMissing), nil, nil, nil},
		{"import_failed after the commit is a failure with no version", updates.Failed(updates.CodeImportFailed), nil, []settleCall{{0, updates.CodeImportFailed}}, nil},
		{"unchanged settles with no version and no failure", updates.Unchanged(), nil, []settleCall{{0, ""}}, nil},
		{"not found is revision_state", updates.Result{}, geoipimport.ErrNotFound, nil, importer.ErrRevisionState},
		{"not held is revision_state", updates.Result{}, geoipimport.ErrNotHeld, nil, importer.ErrRevisionState},
	}
	for _, c := range cases {
		s := &fakeSettler{}
		d := app.NewGeoipDeciderForTest(fakeGeoLifecycle{res: c.res, err: c.err}, s)
		_, err := d.Accept(ctx, id, by)
		if !errors.Is(err, c.wantErr) || (c.wantErr == nil && err != nil) {
			t.Errorf("%s: error %v, want %v", c.name, err, c.wantErr)
		}
		if len(s.calls) != len(c.want) || (len(c.want) == 1 && s.calls[0] != c.want[0]) {
			t.Errorf("%s: settled %+v, want %+v", c.name, s.calls, c.want)
		}
	}

	// A settle that fails is the caller's machinery error, so the request is not answered and the next pass takes it again.
	boom := errors.New("settle")
	if _, err := app.NewGeoipDeciderForTest(fakeGeoLifecycle{res: updates.Activated(3)}, &fakeSettler{err: boom}).Accept(ctx, id, by); !errors.Is(err, boom) {
		t.Errorf("a failed settle: error %v", err)
	}

	// A reject settles with no version and no failure; a refusal settles nothing.
	s := &fakeSettler{}
	if err := app.NewGeoipDeciderForTest(fakeGeoLifecycle{}, s).Reject(ctx, id, by); err != nil || len(s.calls) != 1 || s.calls[0] != (settleCall{}) {
		t.Errorf("reject: error %v, settled %+v", err, s.calls)
	}
	s = &fakeSettler{}
	if err := app.NewGeoipDeciderForTest(fakeGeoLifecycle{err: geoipimport.ErrNotHeld}, s).Reject(ctx, id, by); !errors.Is(err, importer.ErrRevisionState) || len(s.calls) != 0 {
		t.Errorf("reject of a revision not held: error %v, settled %+v", err, s.calls)
	}
}

type fakeMaintainer struct {
	version   uint64
	published bool
	err       error
}

func (fakeMaintainer) Kind() updates.Kind { return signv1.Kind_KIND_GEOIP }
func (f fakeMaintainer) MaintainPublished(context.Context) (uint64, bool, error) {
	return f.version, f.published, f.err
}

type fakeRepairSettler struct {
	versions []uint64
	err      error
}

func (s *fakeRepairSettler) SettleRepaired(_ context.Context, _ updates.Kind, version uint64) error {
	s.versions = append(s.versions, version)
	return s.err
}

// The hourly step tells the engine only when the importer published (GEOW-r4-1): a healthy hour settles nothing, a repair names its version,
// and an error of either side is returned.
func TestMaintainTellsTheEngineWhenItPublished(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("maintain")
	settleErr := errors.New("settle")
	cases := []struct {
		name     string
		m        fakeMaintainer
		settleEr error
		want     []uint64
		wantErrs []error
	}{
		{"a healthy hour", fakeMaintainer{}, nil, nil, nil},
		{"a repair names its version", fakeMaintainer{version: 7, published: true}, nil, []uint64{7}, nil},
		{"a failed sweep after a repair still settles", fakeMaintainer{version: 7, published: true, err: boom}, nil, []uint64{7}, []error{boom}},
		{"a failed repair settles nothing", fakeMaintainer{err: boom}, nil, nil, []error{boom}},
		{"a failed settle is returned", fakeMaintainer{version: 7, published: true}, settleErr, []uint64{7}, []error{settleErr}},
	}
	for _, c := range cases {
		s := &fakeRepairSettler{err: c.settleEr}
		err := app.MaintainAndSettleForTest(c.m, s)(ctx)
		if len(s.versions) != len(c.want) || (len(c.want) == 1 && s.versions[0] != c.want[0]) {
			t.Errorf("%s: settled %v, want %v", c.name, s.versions, c.want)
		}
		if len(c.wantErrs) == 0 && err != nil {
			t.Errorf("%s: error %v", c.name, err)
		}
		for _, w := range c.wantErrs {
			if !errors.Is(err, w) {
				t.Errorf("%s: error %v, want %v", c.name, err, w)
			}
		}
	}
}
