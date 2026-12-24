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

// The note of a file that no importer read is not what a person decided on: the class lost its directory and got it back between the month
// that was held and the decision. The note stays, and the accept still names its version. Mutation: the decision clears every held note.
func TestSettleDecidedKeepsTheNoteOfAFileNoImporterRead(t *testing.T) {
	k := newKit(t, nil)
	active := int64(5)
	st := k.db.status["geoip"]
	st.Enabled, st.LastError, st.AvailableNote, st.ActiveVersion = true, "held", "no_importer", &active
	k.db.status["geoip"] = st

	if err := k.eng.SettleDecided(context.Background(), signv1.Kind_KIND_GEOIP, 9, ""); err != nil {
		t.Fatal(err)
	}
	st = k.db.class("geoip")
	if st.LastError != "held" || st.AvailableNote != "no_importer" || st.ActiveVersion == nil || *st.ActiveVersion != 9 {
		t.Fatalf("class row %+v, want version 9 and the note no_importer", st)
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

// A failed accept is repaired by the importer's hourly Maintain (GEOW-r4-1, GEOW-r4-3): once it publishes, the class row names the new
// version, loses the import_failed failure and its streak, and no alert follows a day later. A failure that is not import_failed is the
// source's, so the repair names the version and leaves it.
func TestSettleRepairedClearsAFailedAcceptsFailure(t *testing.T) {
	k := newKit(t, nil)
	tried := k.clock.Now().Add(-time.Hour)
	active := int64(5)
	st := k.db.status["geoip"]
	st.Enabled, st.LastError, st.LastTryAt, st.LastOKAt, st.Failures, st.ActiveVersion = true, "held", &tried, &tried, 0, &active
	k.db.status["geoip"] = st
	ctx := context.Background()

	if err := k.eng.SettleDecided(ctx, signv1.Kind_KIND_GEOIP, 0, updates.CodeImportFailed); err != nil {
		t.Fatal(err)
	}
	k.clock.Add(2 * time.Hour)
	if err := k.eng.SettleRepaired(ctx, signv1.Kind_KIND_GEOIP, 9, false); err != nil {
		t.Fatal(err)
	}
	st = k.db.class("geoip")
	if st.LastError != "" || st.Failures != 0 || st.ActiveVersion == nil || *st.ActiveVersion != 9 || st.State == "failing" {
		t.Fatalf("class row %+v, want clean at version 9", st)
	}
	if st.LastOKAt == nil || !st.LastOKAt.After(tried) {
		t.Fatalf("class row %+v: the repair is a success of the class", st)
	}
	k.clock.Add(48 * time.Hour)
	k.tick()
	if al := k.db.openAlerts("update_failed"); len(al) != 0 {
		t.Fatalf("alerts %+v, want none for a class the repair made good", al)
	}

	// The source's own failure stays; only the version moves.
	st = k.db.class("geoip")
	st.LastError, st.Failures = "unreachable", 2
	k.db.status["geoip"] = st
	if err := k.eng.SettleRepaired(ctx, signv1.Kind_KIND_GEOIP, 10, false); err != nil {
		t.Fatal(err)
	}
	st = k.db.class("geoip")
	if st.LastError != "unreachable" || st.Failures != 2 || *st.ActiveVersion != 10 {
		t.Fatalf("class row %+v: another code is not the repair's to clear", st)
	}
	// A kind that is no class changes nothing, and version 0 (nothing was published) never moves the version.
	if err := k.eng.SettleRepaired(ctx, signv1.Kind_KIND_UNSPECIFIED, 1, false); err != nil {
		t.Fatal(err)
	}
	if err := k.eng.SettleRepaired(ctx, signv1.Kind_KIND_GEOIP, 0, false); err != nil || *k.db.class("geoip").ActiveVersion != 10 {
		t.Fatalf("version 0: error %v", err)
	}
}

// A held note that no held month stands behind goes with the next hourly step, published or not: a decision whose SettleDecided failed left
// it (GEOW-r3-2). While a month does wait, the note stays, and so does the note of a file that no importer read, although nothing waits.
// Mutations, one each: the note is never cleared (the first two cases); it is cleared although a month waits (the third and the fourth);
// version 0 is written as the active version (the second); the note no_importer is cleared with the others (the last two).
func TestSettleRepairedClearsAHeldNoteOnlyWhenNothingWaits(t *testing.T) {
	cases := []struct {
		name     string
		note     string
		version  uint64
		waits    bool
		wantErr  string
		wantNote string
		wantVer  int64
	}{
		{"a repair with nothing waiting", "licence", 9, false, "", "", 9},
		{"nothing published, nothing waiting", "licence", 0, false, "", "", 5},
		{"a repair while the next month waits", "licence", 9, true, "held", "licence", 9},
		{"nothing published, a month waits", "licence", 0, true, "held", "licence", 5},
		{"a repair, a file no importer read", "no_importer", 9, false, "held", "no_importer", 9},
		{"nothing published, a file no importer read", "no_importer", 0, false, "held", "no_importer", 5},
	}
	for _, c := range cases {
		k := newKit(t, nil)
		tried := k.clock.Now().Add(-time.Hour)
		active := int64(5)
		st := k.db.status["geoip"]
		st.Enabled, st.LastError, st.AvailableNote, st.LastTryAt, st.LastOKAt, st.ActiveVersion = true, "held", c.note, &tried, &tried, &active
		k.db.status["geoip"] = st
		if err := k.eng.SettleRepaired(context.Background(), signv1.Kind_KIND_GEOIP, c.version, c.waits); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		st = k.db.class("geoip")
		if st.LastError != c.wantErr || st.AvailableNote != c.wantNote || st.ActiveVersion == nil || *st.ActiveVersion != c.wantVer {
			t.Errorf("%s: class row %+v", c.name, st)
		}
		if st.LastOKAt == nil || !st.LastOKAt.Equal(tried) || st.Failures != 0 {
			t.Errorf("%s: class row %+v: taking a note off is not a try of the class", c.name, st)
		}
	}
}

// A publish that a dead root or grant refused is repaired once the root is rotated: the codes PublishCode gives are the publish's own
// failure as import_failed is, so the repair clears them too.
//
// Mutation: only import_failed cleared, which leaves a class failing with grant_expired over files the nodes already have.
func TestSettleRepairedClearsAnExpiryOnceThePublishWorks(t *testing.T) {
	for _, code := range []updates.Code{updates.CodeGrantExpired, updates.CodeRootExpired} {
		k := newKit(t, nil)
		ctx := context.Background()
		if err := k.eng.SettleDecided(ctx, signv1.Kind_KIND_GEOIP, 0, code); err != nil {
			t.Fatal(err)
		}
		if st := k.db.class("geoip"); st.LastError != string(code) || st.Failures != 1 {
			t.Fatalf("setup: class row %+v", st)
		}
		if err := k.eng.SettleRepaired(ctx, signv1.Kind_KIND_GEOIP, 9, false); err != nil {
			t.Fatal(err)
		}
		if st := k.db.class("geoip"); st.LastError != "" || st.Failures != 0 || st.ActiveVersion == nil || *st.ActiveVersion != 9 {
			t.Errorf("%s: class row %+v, want clean at version 9", code, st)
		}
	}
}
