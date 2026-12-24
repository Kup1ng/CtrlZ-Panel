package app_test

import (
	"context"
	"errors"
	"slices"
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
	waits     bool
	waitsErr  error
}

func (fakeMaintainer) Kind() updates.Kind { return signv1.Kind_KIND_GEOIP }
func (f fakeMaintainer) MaintainPublished(context.Context) (uint64, bool, error) {
	return f.version, f.published, f.err
}
func (f fakeMaintainer) Waits(context.Context) (bool, error) { return f.waits, f.waitsErr }

type repairCall struct {
	version uint64
	waits   bool
}

type fakeRepairSettler struct {
	calls []repairCall
	err   error
}

func (s *fakeRepairSettler) SettleRepaired(_ context.Context, _ updates.Kind, version uint64, waits bool) error {
	s.calls = append(s.calls, repairCall{version, waits})
	return s.err
}

// The hourly step tells the engine when the importer published (GEOW-r4-1) and when no month waits, so that a held note left behind goes
// (GEOW-r3-2): an hour with a month waiting and nothing published settles nothing, and so does one whose repair failed, although nothing
// waits any more (the note is then what says an accepted month is unpublished). A repair names its version, an unknown answer counts as
// waiting, and an error of any side is returned.
func TestMaintainTellsTheEngineWhatItFound(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("maintain")
	settleErr := errors.New("settle")
	waitsErr := errors.New("waits")
	cases := []struct {
		name     string
		m        fakeMaintainer
		settleEr error
		want     []repairCall
		wantErrs []error
	}{
		{"a month waits and nothing was published", fakeMaintainer{waits: true}, nil, nil, nil},
		{"a healthy hour with nothing waiting", fakeMaintainer{}, nil, []repairCall{{0, false}}, nil},
		{"a repair names its version", fakeMaintainer{version: 7, published: true}, nil, []repairCall{{7, false}}, nil},
		{"a repair while the next month waits", fakeMaintainer{version: 7, published: true, waits: true}, nil, []repairCall{{7, true}}, nil},
		{"a version that was not published is not named", fakeMaintainer{version: 7}, nil, []repairCall{{0, false}}, nil},
		{"a failed sweep after a repair still settles", fakeMaintainer{version: 7, published: true, err: boom}, nil, []repairCall{{7, false}}, []error{boom}},
		{"a failed repair names no version", fakeMaintainer{err: boom, waits: true}, nil, nil, []error{boom}},
		{"a failed repair with nothing waiting keeps the note", fakeMaintainer{err: boom}, nil, nil, []error{boom}},
		{"an unknown wait keeps the note", fakeMaintainer{waitsErr: waitsErr}, nil, nil, []error{waitsErr}},
		{"an unknown wait after a repair", fakeMaintainer{version: 7, published: true, waitsErr: waitsErr}, nil, []repairCall{{7, true}}, []error{waitsErr}},
		{"a failed settle is returned", fakeMaintainer{version: 7, published: true}, settleErr, []repairCall{{7, false}}, []error{settleErr}},
	}
	for _, c := range cases {
		s := &fakeRepairSettler{err: c.settleEr}
		err := app.MaintainAndSettleForTest(c.m, s)(ctx)
		if !slices.Equal(s.calls, c.want) {
			t.Errorf("%s: settled %+v, want %+v", c.name, s.calls, c.want)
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
