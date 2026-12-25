package hostops

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

// S51-2-1, C51-2-1: a release can be kept between the one in use and the one it came from, one the operator had left. A rollback that
// failed before the switch and is typed again goes where it was going, as often as it is typed, and not to that one.
// Mutation: leaving ranFrom empty after a failed rollback puts the host on 26.11.5.
func TestARollbackTypedAgainGoesWhereTheFailedOneWas(t *testing.T) {
	k := killedAt(t, "script data")
	between := k.archiveOf("26.11.5", "26.0.0", 171, 150*time.Minute)
	if _, err := k.tk.tree.Stage(between, k.tk.root, k.tk.now, 0); err != nil {
		t.Fatal(err)
	}
	since := ""
	for i := range 3 {
		k.imageHeld = "bbbb2222"
		if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeFailed {
			t.Fatalf("failing rollback %d: exit %d\n%s", i, code, k.out)
		}
		st := k.state0()
		if st.To != "26.11.0" || k.link() != "26.12.0" {
			t.Fatalf("failing rollback %d: link %s, state %+v\n%s", i, k.link(), st, k.out)
		}
		if i == 0 {
			// The time the release gone back to had gone in use travels with the marks, or a later restore line loses its second.
			st.ToSince, since = "2026-11-20T10:00:00.000Z", "2026-11-20T10:00:00.000Z"
			if err := k.env.State.Write(st); err != nil {
				t.Fatal(err)
			}
		} else if st.ToSince != since {
			t.Errorf("failing rollback %d: to_since %q, want %q", i, st.ToSince, since)
		}
	}
	k.imageHeld = imageID
	if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeOK || k.link() != "26.11.0" {
		t.Fatalf("exit %d, link %s\n%s\n%s", code, k.link(), k.out, strings.Join(k.log, "\n"))
	}
}

// S51-2-1: when the release the failed rollback was going to is gone, another one is not taken in its place.
// Mutation: dropping the refusal goes to 26.11.5.
func TestARollbackTypedAgainIsRefusedWhenItsReleaseIsGone(t *testing.T) {
	k := killedAt(t, "script data")
	between := k.archiveOf("26.11.5", "26.0.0", 171, 150*time.Minute)
	if _, err := k.tk.tree.Stage(between, k.tk.root, k.tk.now, 0); err != nil {
		t.Fatal(err)
	}
	k.imageHeld = "bbbb2222"
	if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeFailed {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	k.imageHeld = imageID
	gone, err := k.tk.tree.Read("26.11.0")
	if err != nil {
		t.Fatal(err)
	}
	k.tk.tree.Unstage(gone)
	k.out.Reset()
	if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeRefused || !strings.Contains(k.out.String(), "not_from") || k.link() != "26.12.0" {
		t.Fatalf("exit %d, link %s\n%s", code, k.link(), k.out)
	}
	// R-5: closed by --abandon, the failed rollback holds nobody to a release that is gone. Mutation: refusing here too leaves no command.
	st := k.state0()
	st.Error = "abandoned"
	if err := k.env.State.Write(st); err != nil {
		t.Fatal(err)
	}
	k.out.Reset()
	if code := Rollback(context.Background(), RollbackConfig{}, k.env); code == UpgradeRefused || strings.Contains(k.out.String(), "not_from") {
		t.Fatalf("after --abandon: exit %d\n%s", code, k.out)
	}
}

// C51-2-2: the upgrade that a first rollback closed and could not yet report travels on into the next rollback, and is sent by it.
// Mutation: not carrying Closed loses release.upgraded and leaves no trace of the closed run in the state.
func TestARollbackTypedAgainCarriesTheClosedUpgrade(t *testing.T) {
	k := killedAt(t, "script data")
	upgrade := k.state0().Run
	k.rec.failNote = map[string]bool{EventReleaseUpgraded: true}
	for i := range 2 {
		k.imageHeld = "bbbb2222"
		if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeFailed {
			t.Fatalf("failing rollback %d: exit %d\n%s", i, code, k.out)
		}
		if st := k.state0(); st.Closed == nil || st.Closed.Run != upgrade || st.Kind != string(opsrec.KindRollback) {
			t.Fatalf("failing rollback %d: %+v\n%s", i, st, k.out)
		}
	}
	if !strings.Contains(k.out.String(), "it goes with this run") || strings.Contains(k.out.String(), "is lost with this run") {
		t.Errorf("the warning:\n%s", k.out)
	}
	k.rec.failNote = nil
	k.imageHeld = imageID
	if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeOK {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	if st := k.state0(); st.Closed != nil || !slices.Contains(k.rec.notes, EventReleaseUpgraded) {
		t.Errorf("%+v, notes %v\n%s", st, k.rec.notes, k.out)
	}
}
