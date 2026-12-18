package updates_test

import (
	"context"
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// A person's decision on a held import ends the wait in the class row (GEOW-r2-1): the held note goes, an accept names the version the nodes
// are offered, and nothing of the try, the success or the failures moves, because a decision is not a try of the class.
func TestSettleDecidedClearsTheHeldNoteAndNamesTheVersion(t *testing.T) {
	k := newKit(t, nil)
	tried := k.clock.Now().Add(-time.Hour)
	set := func(lastError, note string, active int64) {
		st := k.db.status["geoip"]
		st.LastError, st.AvailableNote, st.LastTryAt, st.LastOKAt, st.Failures = lastError, note, &tried, &tried, 0
		st.ActiveVersion = &active
		k.db.status["geoip"] = st
	}
	cases := []struct {
		name          string
		lastError     string
		version       uint64
		failed        updates.Code
		wantErr       string
		wantNote      string
		wantActiveVer int64
	}{
		{"an accept", "held", 9, "", "", "", 9},
		{"a reject names no version", "held", 0, "", "", "", 5},
		{"a failure code is the source's and stays", "unreachable", 9, "", "unreachable", "reason", 9},
	}
	for _, c := range cases {
		set(c.lastError, "reason", 5)
		if err := k.eng.SettleDecided(context.Background(), signv1.Kind_KIND_GEOIP, c.version, c.failed); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		st := k.db.class("geoip")
		if st.LastError != c.wantErr || st.AvailableNote != c.wantNote || st.ActiveVersion == nil || *st.ActiveVersion != c.wantActiveVer {
			t.Errorf("%s: class row %+v", c.name, st)
		}
		if st.LastOKAt == nil || !st.LastOKAt.Equal(tried) || st.LastTryAt == nil || !st.LastTryAt.Equal(tried) || st.Failures != 0 {
			t.Errorf("%s: class row %+v: a decision is not a try of the class", c.name, st)
		}
	}
	// A kind that is no class changes nothing and is no error.
	if err := k.eng.SettleDecided(context.Background(), signv1.Kind_KIND_UNSPECIFIED, 1, ""); err != nil {
		t.Fatal(err)
	}
}

// An accept that committed the month but could not publish its bundle is a failed try of the class (GEOW-r3-4): the held note goes, the code
// and the failure count show on the row, the active version stays what the nodes are offered, and the alert of a failure that lasts is raised.
// A clean row would have hidden that the nodes still serve last month.
func TestSettleDecidedRecordsAFailureAfterTheCommit(t *testing.T) {
	k := newKit(t, nil)
	tried := k.clock.Now().Add(-time.Hour)
	active := int64(5)
	st := k.db.status["geoip"]
	st.Enabled, st.LastError, st.AvailableNote, st.LastTryAt, st.LastOKAt, st.Failures, st.ActiveVersion = true, "held", "licence", &tried, &tried, 0, &active
	k.db.status["geoip"] = st

	if err := k.eng.SettleDecided(context.Background(), signv1.Kind_KIND_GEOIP, 0, updates.CodeImportFailed); err != nil {
		t.Fatal(err)
	}
	st = k.db.class("geoip")
	if st.LastError != string(updates.CodeImportFailed) || st.AvailableNote != "" || st.Failures != 1 || st.ActiveVersion == nil || *st.ActiveVersion != 5 {
		t.Fatalf("class row %+v, want the failure code, one failure, no held note and the old version", st)
	}
	if st.LastOKAt == nil || !st.LastOKAt.Equal(tried) {
		t.Fatalf("class row %+v: a failed try is no success", st)
	}
	k.clock.Add(25 * time.Hour)
	k.tick()
	if al := k.db.openAlerts("update_failed"); len(al) != 1 || al[0].Key != "geoip" {
		t.Fatalf("alerts %+v, want update_failed for geoip once the failure has lasted a day", al)
	}
}
