package hostops

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// The step after the link moved fails: the previous release comes back by itself, healthy, and the run says 7 (10.9 item 4 step 7 and item 5).
// Mutation: skipping the migrate of the failed release before the switch, rolling back with ApplyHost, or leaving versions.json on the
// failed release each fails one check.
func TestUpgradeFailingEndTestRollsBackByItself(t *testing.T) {
	k := newUpKit(t)
	k.readyFails = func(link string) bool { return link == "26.12.0" }
	code := k.upgrade(UpgradeConfig{})
	if code != UpgradeRolledBack {
		t.Fatalf("exit %d\n%s\n%s", code, k.out, strings.Join(k.log, "\n"))
	}
	if k.link() != "26.11.0" || k.versions().Panel != "26.11.0" || k.versions().Node != 7 {
		t.Errorf("link %s, versions %+v: the panel goes back and the node version never goes down", k.link(), k.versions())
	}
	// After the failed ready check of 26.12.0: the migrate of 26.12.0 (CheckReach), then the stack of 26.11.0, then its ready check.
	iFail := k.index("script ready 26.12.0")
	iMig := -1
	for i, l := range k.log {
		if i > iFail && l == "script migrate 26.12.0@26.12.0" {
			iMig = i
		}
	}
	iStop := -1
	for i, l := range k.log {
		if i > iFail && strings.HasPrefix(l, "script stop-apps 26.11.0@26.11.0") {
			iStop = i
		}
	}
	if iMig < 0 || iStop < 0 || iMig > iStop {
		t.Fatalf("the rollback sequence is wrong:\n%s", strings.Join(k.log, "\n"))
	}
	for _, l := range k.log[iFail:] {
		if strings.HasPrefix(l, "applyhost") || strings.HasPrefix(l, "script bootstrap-repair 26.11.0") {
			t.Errorf("the rollback ran %q", l)
		}
	}
	if !strings.Contains(strings.Join(k.log[iStop:], "\n"), "script ready 26.11.0@26.11.0") {
		t.Error("the end test did not run on the previous release")
	}
	st := k.state0()
	if !st.Ended || st.State != "failed" || !st.RolledBack || st.Error != "unhealthy" {
		t.Errorf("state %+v", st)
	}
	if !st.NoteWritten(EventReleaseUpgraded) || !st.NoteWritten(EventReleaseRolledBack) {
		t.Errorf("notes %v", st.Notes)
	}
	if f := k.rec.fields[EventReleaseRolledBack]; f["from"] != "26.12.0" || f["to"] != "26.11.0" || f["automatic"] != "true" {
		t.Errorf("the rolled_back note says %v", f)
	}
	r := k.lastRun()
	if r.State != opsrec.StateFailed || r.Detail["rolled_back"] != true || r.Detail["error"] != "unhealthy" {
		t.Errorf("the record is %+v", r.Detail)
	}
}

func TestUpgradeWayBackClosedByMinCodeNamesTheRestore(t *testing.T) {
	k := newUpKit(t)
	k.readyFails = func(link string) bool { return link == "26.12.0" }
	// The migration of 26.12.0 raised the floor above the code of 26.11.0 (170).
	k.minCode = 175
	code := k.upgrade(UpgradeConfig{})
	if code != UpgradeWayBackClosed {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	st := k.state0()
	if k.link() != "26.12.0" || st.Rollback != "min_code" {
		t.Errorf("link %s, rollback %q", k.link(), st.Rollback)
	}
	// T is one second before the switch, the last day 14 days after it, and the line names the previous release.
	want := "sudo ctrlz restore full --release 26.11.0 --to 2026-12-04T11:59:59Z --last-worked TIME --identity FILE"
	if !strings.Contains(k.out.String(), want) || !strings.Contains(k.out.String(), "2026-12-18T11:59:59Z") {
		t.Errorf("the restore line is not in %q", k.out)
	}
	// Nothing ran for the way back: no migrate of the failed release, no stack of the older one.
	for _, l := range k.log {
		if strings.Contains(l, "26.11.0@") {
			t.Errorf("a rollback step ran: %q", l)
		}
	}
	if r := k.lastRun(); r.State != opsrec.StateFailed || r.Detail["rollback"] != "min_code" || r.Detail["restore_until"] != "2026-12-04T11:59:59Z" || r.Detail["rollback_to"] != "26.11.0" {
		t.Errorf("record %+v", r.Detail)
	}
}

// The command: the previous release is the kept one with the highest manifest version below the one in use, and each closed word has its
// own cause. Mutation: ordering by name, or judging the words in another order, changes a row.
func TestRollbackCommandAndItsClosedWords(t *testing.T) {
	setup := func(t *testing.T) *upKit {
		k := newUpKit(t)
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
			t.Fatalf("the upgrade: %d\n%s", code, k.out)
		}
		k.log, k.rec.runs, k.rec.notes = nil, nil, nil
		k.out.Reset()
		return k
	}
	t.Run("goes back", func(t *testing.T) {
		k := setup(t)
		if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeOK {
			t.Fatalf("exit %d\n%s", code, k.out)
		}
		if k.link() != "26.11.0" || k.versions().Panel != "26.11.0" || k.versions().Node != 7 {
			t.Errorf("link %s versions %+v", k.link(), k.versions())
		}
		if k.index("script migrate 26.12.0@26.12.0") < 0 || k.index("applyhost") >= 0 || k.index("raise") >= 0 {
			t.Errorf("sequence:\n%s", strings.Join(k.log, "\n"))
		}
		if f := k.rec.fields[EventReleaseRolledBack]; f["automatic"] != "false" || f["from"] != "26.12.0" || f["to"] != "26.11.0" {
			t.Errorf("note %v", f)
		}
		if r := k.lastRun(); r.Kind != opsrec.KindRollback || r.State != opsrec.StateOK {
			t.Errorf("record %+v", r)
		}
		// A second rollback has no earlier release left.
		if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeWayBackClosed || !strings.Contains(k.out.String(), "no earlier release") {
			t.Errorf("the second rollback: exit %d, %q", code, k.out)
		}
	})
	for name, c := range map[string]struct {
		mut  func(*upKit)
		word string
	}{
		"not kept": {func(k *upKit) {
			_ = os.WriteFile(k.tk.tree.releases()+"/26.11.0/host/ctrlz-host", []byte("changed"), 0o644)
		}, "do not match its manifest"},
		"min_code": {func(k *upKit) { k.minCode = 180 }, "restore full --release 26.11.0 --to 2026-12-04T11:59:59Z"},
	} {
		t.Run(c.word+" "+name, func(t *testing.T) {
			k := setup(t)
			c.mut(k)
			code := Rollback(context.Background(), RollbackConfig{}, k.env)
			if code != UpgradeWayBackClosed || !strings.Contains(k.out.String(), c.word) {
				t.Fatalf("exit %d, %q", code, k.out)
			}
			if k.link() != "26.12.0" || k.index("script") >= 0 {
				t.Errorf("something ran: link %s %v", k.link(), k.log)
			}
		})
	}
}

func TestUpgradeNotesAreWrittenByTheNextRun(t *testing.T) {
	k := newUpKit(t)
	k.rec.failNote = map[string]bool{EventReleaseUpgraded: true}
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeNotesPending {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	if st := k.state0(); !st.Ended || st.State != "ok" || st.NoteWritten(EventReleaseUpgraded) {
		t.Fatalf("state %+v", st)
	}
	backups := 0
	for _, l := range k.log {
		if strings.HasPrefix(l, "backup") {
			backups++
		}
	}
	k.rec.failNote = nil
	k.log = nil
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
		t.Fatalf("the second run: exit %d\n%s", code, k.out)
	}
	if len(k.log) != 1 || k.log[0] != "note release.upgraded" {
		t.Errorf("the second run did more than write the note: %v", k.log)
	}
	if !k.state0().NoteWritten(EventReleaseUpgraded) || backups != 3 {
		t.Errorf("state %+v, backups %d", k.state0(), backups)
	}
	// And a third run has nothing to write.
	k.log = nil
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK || len(k.log) != 0 {
		t.Errorf("the third run: exit %d, %v", code, k.log)
	}
}

func TestUpgradeBothReleasesUnhealthyIsAFailureNotARollback(t *testing.T) {
	k := newUpKit(t)
	k.readyFails = func(string) bool { return true }
	code := k.upgrade(UpgradeConfig{})
	if code != UpgradeFailed {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	if !strings.Contains(k.out.String(), "did not come up either") {
		t.Errorf("%q", k.out)
	}
	if st := k.state0(); st.RolledBack {
		t.Errorf("a failed rollback was recorded as one: %+v", st)
	}
}

var _ = errors.New
var _ = fmt.Sprint

// The release in use forbids going below its own min_version: the way back is closed by CheckRollbackTarget and only a newer release helps.
// Mutation: dropping the CheckRollbackTarget test from planRollback makes the rollback go through.
func TestRollbackBelowMinVersionIsClosed(t *testing.T) {
	min := manifest.VersionNumber(installNow.Add(-3*time.Hour).Unix()) + 1
	k := newUpKitMin(t, min)
	if code := k.upgrade(UpgradeConfig{Yes: true}); code != UpgradeOK {
		t.Fatalf("the upgrade: %d %s", code, k.out)
	}
	k.log = nil
	k.out.Reset()
	if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeWayBackClosed || !strings.Contains(k.out.String(), "min_version") {
		t.Fatalf("exit %d, %q", code, k.out)
	}
	if k.link() != "26.12.0" || k.index("script") >= 0 {
		t.Errorf("something ran: %s %v", k.link(), k.log)
	}
}

// W22 C3 F2, the pair window of 10.1: a panel of N works with nodes of N and N-1, and a node of N with a panel of N and N-1. After an upgrade
// the nodes hold N's bundle, so the first rollback (N to N-1) is inside the window and the second (N-1 to N-2) is not: it is closed with
// below_nodes and nothing runs. Where the bundle did not change between releases the way stays open.
// Mutation: dropping belowNodes from planRollback lets the second rollback through (row one fails); comparing against the nodes of the
// release being left instead of the one in use refuses the first rollback too.
func TestRollbackTwoReleasesBelowTheNodesIsClosed(t *testing.T) {
	older := func(k *upKit, nv uint64) {
		a := k.tk.k.releaseArchiveAt(t, upFilesNV(k.tk, "26.10.0", "26.0.0", 170, false, nv), installNow.Add(-4*time.Hour), 1)
		if _, err := k.tk.tree.Stage(a, k.tk.root, k.tk.now, 0); err != nil {
			t.Fatal(err)
		}
	}
	run := func(t *testing.T, k *upKit) {
		t.Helper()
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
			t.Fatalf("the upgrade: %d\n%s", code, k.out)
		}
		if st := k.state0(); st.Rollback != "open" {
			t.Errorf("the way after the upgrade is %q, want open (the nodes sit at the bundle of the release in use)", st.Rollback)
		}
	}
	t.Run("the node bundle moved with each release", func(t *testing.T) {
		k := newUpKitNV(t, 1, 6) // 26.10.0 carries 5, 26.11.0 carries 6, 26.12.0 carries 7
		older(k, 5)
		run(t, k)
		if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeOK || k.link() != "26.11.0" {
			t.Fatalf("the first rollback, inside the window: exit %d, link %s\n%s", code, k.link(), k.out)
		}
		k.log = nil
		k.out.Reset()
		code := Rollback(context.Background(), RollbackConfig{}, k.env)
		if code != UpgradeWayBackClosed || !strings.Contains(k.out.String(), "pair window") {
			t.Fatalf("the second rollback: exit %d, %q", code, k.out)
		}
		if k.link() != "26.11.0" || k.versions().Panel != "26.11.0" || k.versions().Node != 7 || k.index("script") >= 0 {
			t.Errorf("something moved: link %s, versions %+v, %v", k.link(), k.versions(), k.log)
		}
	})
	t.Run("the node bundle did not change", func(t *testing.T) {
		k := newUpKit(t) // all three carry 7
		older(k, 7)
		run(t, k)
		for _, want := range []string{"26.11.0", "26.10.0"} {
			if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeOK || k.link() != want {
				t.Fatalf("rollback to %s: exit %d, link %s\n%s", want, code, k.link(), k.out)
			}
		}
	})
}

// The automatic rollback of a failed upgrade goes back to the release the run came from whatever the nodes hold: the run itself raised them,
// and refusing it would leave the panel on the release that failed. Here versions.json already holds a node bundle above the new release's.
// Mutation: moving the below_nodes test into judgeWay ends this run with exit 8 and the panel on 26.12.0.
func TestAutomaticRollbackIsNotRefusedForNodesAbove(t *testing.T) {
	k := newUpKit(t)
	if err := trust.UpdateVersions(k.tk.tree.Trust, func(v *trust.Versions) { v.Node = 9 }); err != nil {
		t.Fatal(err)
	}
	k.readyFails = func(link string) bool { return link == "26.12.0" }
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeRolledBack || k.link() != "26.11.0" {
		t.Fatalf("exit %d, link %s\n%s", code, k.link(), k.out)
	}
}
