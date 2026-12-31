package backup

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

// Mutation: NeverInitialised reading only the key (a repository that lost its key then looks like a new panel: every timer run ends
// quietly and nothing is backed up with no alert), or KeyLost speaking during a restore.
func TestAServerThatLostItsKeyIsNotANewOne(t *testing.T) {
	fresh := newRig2(t, false)
	if !fresh.env.NeverInitialised() || fresh.env.KeyLost() {
		t.Fatalf("a new panel: never %v, lost %v", fresh.env.NeverInitialised(), fresh.env.KeyLost())
	}
	r := newRig(t)
	if r.env.NeverInitialised() || r.env.KeyLost() {
		t.Fatalf("after init: never %v, lost %v", r.env.NeverInitialised(), r.env.KeyLost())
	}
	if _, err := r.env.WALRun(testCtx()); err != nil { // the first run writes the catalog's first line
		t.Fatal(err)
	}
	if err := os.Remove(r.env.Paths.signKey()); err != nil {
		t.Fatal(err)
	}
	if r.env.NeverInitialised() || !r.env.KeyLost() {
		t.Fatalf("a lost key: never %v, lost %v", r.env.NeverInitialised(), r.env.KeyLost())
	}
	st, err := r.env.BuildStatus(testCtx(), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := opsrec.Conditions(opsrec.Facts{Now: r.now, StatusAt: r.now, Status: &st})
	if !st.Initialised || st.VerifyOK == nil || *st.VerifyOK || !slices.Contains(got, opsrec.AlertVerifyFailed) {
		t.Fatalf("a lost key raises %v from %+v", got, st)
	}
	// A restore copies the catalog before the secrets bring the key.
	if err := os.WriteFile(filepath.Join(r.env.Paths.Ops, "restore.json"), []byte(`{"id":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err = r.env.BuildStatus(testCtx(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.env.KeyLost() || st.Initialised || st.VerifyOK != nil {
		t.Fatalf("an open restore is told as a lost key: %+v", st)
	}
}

// A `backup init` that stopped between recipients.txt and the key backs nothing up, and every timer run of such a server ends quietly.
//
// Mutation: the row taking its recipients from recipients.txt alone, which raises no alert at all (the judge says nothing more about a
// repository that is not initialised).
func TestAnInitThatStoppedHalfWayIsNotSilent(t *testing.T) {
	r := newRig2(t, false)
	b, err := os.ReadFile(newRig(t).env.Paths.recipients())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(r.env.Paths.Conf, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.env.Paths.recipients(), b, 0o644); err != nil {
		t.Fatal(err)
	}
	// The minute run over it succeeds quietly: there is no chain for a head line to go to.
	if err := r.env.Tick(testCtx(), nil); err != nil {
		t.Errorf("the minute step: %v", err)
	}
	st, err := r.env.BuildStatus(testCtx(), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := opsrec.Conditions(opsrec.Facts{Now: r.now, StatusAt: r.now, Status: &st})
	if st.Initialised || !slices.Equal(got, []opsrec.AlertKind{opsrec.AlertNoRecipient}) {
		t.Fatalf("a half-made repository raises %v from %+v", got, st)
	}
}
