package hostops

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/upgradescript"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// Tests of the review of lane C3 (round 1): each names the finding it holds and the mutation that makes it fail.

func (k *upKit) count(prefix string) int {
	n := 0
	for _, l := range k.log {
		if strings.HasPrefix(l, prefix) {
			n++
		}
	}
	return n
}

func (k *upKit) afterIndex(first string) []string {
	i := k.index(first)
	if i < 0 {
		return nil
	}
	return k.log[i:]
}

// C3-R1-1 and C3-SEC-1: a step 5 failure rolls back to the old release without the failed release's migrate, which would be the failing
// step again (and brings up that release's Postgres). Exit 7 and the old release up, whatever failed and even with Postgres down.
// Mutation: running the leading migrate whatever the state says leaves "migrate" with two runs and, for `data`, exit 1.
func TestAutomaticRollbackAfterAStackFailureSkipsTheFailedMigrate(t *testing.T) {
	for _, c := range []struct {
		name     string
		fail     string
		psqlDown bool
		migrates int // runs of the failed release's migrate verb, the failing one included
	}{
		{"migrate fails", "migrate@26.12.0", false, 1},
		{"data fails", "data@26.12.0", false, 0},
		{"data fails and postgres is down", "data@26.12.0", true, 0},
		{"stop-apps fails and postgres is down", "stop-apps@26.12.0", true, 0},
		{"bootstrap repair fails", "bootstrap-repair@26.12.0", false, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			k := newUpKit(t)
			k.failScript = map[string]error{c.fail: errors.New("verb failed")}
			if c.psqlDown {
				k.psqlErr = errors.New("psql: connection refused")
			}
			if code := k.upgrade(UpgradeConfig{}); code != UpgradeRolledBack {
				t.Fatalf("exit %d\n%s\n%s", code, k.out, strings.Join(k.log, "\n"))
			}
			if k.link() != "26.11.0" || k.versions().Panel != "26.11.0" {
				t.Errorf("link %s, versions %+v", k.link(), k.versions())
			}
			if n := k.count("script migrate 26.12.0@"); n != c.migrates {
				t.Errorf("the migrate of the failed release ran %d times, want %d:\n%s", n, c.migrates, strings.Join(k.log, "\n"))
			}
			tail := strings.Join(k.afterIndex("script stop-apps 26.11.0@"), "\n")
			for _, want := range []string{"script data 26.11.0@26.11.0", "script migrate 26.11.0@26.11.0", "script apps 26.11.0@26.11.0", "script ready 26.11.0@26.11.0"} {
				if !strings.Contains(tail, want) {
					t.Errorf("%q is missing from the rollback:\n%s", want, strings.Join(k.log, "\n"))
				}
			}
			if st := k.state0(); st.Migrated || !st.RolledBack || !st.Ended {
				t.Errorf("state %+v", st)
			}
		})
	}
}

// A failure after the migrate verb ended with 0 keeps the leading migrate (the schema is the new one, and CheckReach judges it), and with
// Postgres down at that point the way back cannot be judged yet: the floor may have moved, so the link stays and the run stays open
// (T407-upgrade-C1). Once the database answers, `ctrlz rollback` goes back. Mutations: never recording Migrated loses the lead; ending
// the run on the unreadable floor leaves the rollback refused (no open run, and the upgrade recorded as failed for good).
func TestAutomaticRollbackAfterTheMigrateKeepsItsLeadingMigrate(t *testing.T) {
	k := newUpKit(t)
	k.failScript = map[string]error{"apps@26.12.0": errors.New("verb failed")}
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeRolledBack {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	if n := k.count("script migrate 26.12.0@"); n != 2 {
		t.Errorf("the migrate of the failed release ran %d times, want 2 (its own and the lead of the rollback)", n)
	}
	if !k.state0().Migrated {
		t.Error("Migrated is not recorded")
	}
	k2 := newUpKit(t)
	k2.failScript = map[string]error{"apps@26.12.0": errors.New("verb failed")}
	k2.psqlErr = errors.New("psql: connection refused")
	if code := k2.upgrade(UpgradeConfig{}); code != UpgradeFailed || !strings.Contains(k2.out.String(), "the run stays open") {
		t.Fatalf("exit %d\n%s", code, k2.out)
	}
	if st := k2.state0(); st.Ended || st.failedStep() == "" || st.RollingBack != "" || k2.link() != "26.12.0" {
		t.Fatalf("the run of an unreadable floor: %+v, link %s", st, k2.link())
	}
	k2.psqlErr, k2.failScript = nil, nil
	if code := Rollback(context.Background(), RollbackConfig{}, k2.env); code != UpgradeOK || k2.link() != "26.11.0" {
		t.Fatalf("the rollback once the database answers: exit %d, link %s\n%s", code, k2.link(), k2.out)
	}
}

// C3-R1-1 case 3: the link cannot be moved after SwitchedAt is set, which is before step 5. The rollback must not apply the new release's
// migrations to the live database under the old stack.
// Mutation: the leading migrate without the Migrated test runs "script migrate 26.12.0".
func TestAutomaticRollbackAfterAHostFailureRunsNoMigrate(t *testing.T) {
	k := newUpKit(t)
	orig := k.env.Tree.SetLink
	if orig == nil {
		orig = setLink
	}
	k.env.Tree.SetLink = func(link, target string) error {
		if strings.HasSuffix(filepath.ToSlash(target), "/26.12.0") {
			return errors.New("link refused")
		}
		return orig(link, target)
	}
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeRolledBack {
		t.Fatalf("exit %d\n%s\n%s", code, k.out, strings.Join(k.log, "\n"))
	}
	if k.count("script migrate 26.12.0@") != 0 || k.link() != "26.11.0" {
		t.Errorf("link %s\n%s", k.link(), strings.Join(k.log, "\n"))
	}
	if k.state0().Error != "host_failed" {
		t.Errorf("state %+v", k.state0())
	}
}

// A migrate of the failed release that did not end may have stopped between the DROP and the CREATE of a ClickHouse view (p5-analytics
// 3.5), so the rollback runs that release's migrate-analytics once, between the old release's migrate and its apps. A migrate that never
// began, or that ended, is not repeated that way. Mutation: no retry, the retry after the apps, or the retry whenever the upgrade failed.
func TestRollbackOverACutMigrateFinishesTheClickHouseMigration(t *testing.T) {
	const retry = "script migrate-analytics 26.12.0@"
	k := newUpKit(t)
	k.failScript = map[string]error{"migrate@26.12.0": errors.New("verb failed")}
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeRolledBack {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	migrate, at, apps := k.index("script migrate 26.11.0@"), k.index(retry), k.index("script apps 26.11.0@")
	if k.count(retry) != 1 || migrate < 0 || at < migrate || apps < at {
		t.Errorf("want one retry between the migrate and the apps of 26.11.0:\n%s", strings.Join(k.log, "\n"))
	}
	if strings.Contains(k.out.String(), "statistics views may be missing") {
		t.Errorf("a retry that ran well is told as a failure:\n%s", k.out)
	}
	// What a restore reads afterwards (J46-host2-1). Mutation: the retry's success is not written, and the restore tells of missing views.
	if cut := k.state0().CutMigration(); cut != "" {
		t.Errorf("after a retry that ran well upgrade.json still names %s as cut", cut)
	}

	// Best effort: the rollback ends well, and the operator is told what may be missing.
	f := newUpKit(t)
	f.failScript = map[string]error{"migrate@26.12.0": errors.New("verb failed"), "migrate-analytics@26.12.0": errors.New("verb failed")}
	if code := f.upgrade(UpgradeConfig{}); code != UpgradeRolledBack || f.link() != "26.11.0" || f.index("script apps 26.11.0@") < 0 {
		t.Fatalf("exit %d, link %s\n%s", code, f.link(), strings.Join(f.log, "\n"))
	}
	if !strings.Contains(f.out.String(), "statistics views may be missing") {
		t.Errorf("the operator is not told:\n%s", f.out)
	}
	if cut := f.state0().CutMigration(); cut != "26.12.0" {
		t.Errorf("after a retry that failed upgrade.json names %q as cut, want 26.12.0", cut)
	}

	for _, fail := range []string{"data@26.12.0", "apps@26.12.0"} {
		n := newUpKit(t)
		n.failScript = map[string]error{fail: errors.New("verb failed")}
		if code := n.upgrade(UpgradeConfig{}); code != UpgradeRolledBack || n.count(retry) != 0 {
			t.Errorf("%s: exit %d, %d retries", fail, code, n.count(retry))
		}
	}
}

// C3-R1-9 and C3-R3-7: a closed way back (exit 8) leaves the panel on the new release, so the release change is written as release.upgraded
// (the record says the outcome), and no release.rolled_back, which did not happen.
// Mutation: restoring the old expectedNotes leaves the audit log with nothing for a release that is in use.
func TestWayBackClosedWritesTheReleaseChangeAndNoRollbackNote(t *testing.T) {
	k := newUpKit(t)
	k.readyFails = func(link string) bool { return link == "26.12.0" }
	k.minCode = 175
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeWayBackClosed {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	if k.count("note release.upgraded") != 1 || k.count("note release.rolled_back") != 0 || !k.state0().NoteWritten(EventReleaseUpgraded) {
		t.Errorf("notes %v", k.log)
	}
	if f := k.rec.fields[EventReleaseUpgraded]; f["from"] != "26.11.0" || f["to"] != "26.12.0" {
		t.Errorf("the note says %v", f)
	}
}

// C3-R1-6: Ctrl-C or SIGTERM at any call leaves the run open, rolls nothing back, and the same command goes on to the end. A cancelled
// context judged as a failure closes the run with the stack stopped and refuses the same file the next time as "not newer".
// Mutation: dropping the ctx.Err() test from failed() makes some tick end the run ("ended") or run a script of 26.11.0.
func TestUpgradeInterruptedAtEachCallAndRunAgain(t *testing.T) {
	probe := newUpKit(t)
	if code := probe.upgrade(UpgradeConfig{}); code != UpgradeOK {
		t.Fatal(code)
	}
	for at := 1; at <= probe.ticks; at++ {
		k := newUpKit(t)
		ctx, cancel := context.WithCancel(context.Background())
		k.cancel, k.cancelAt = cancel, at
		code := Upgrade(ctx, UpgradeConfig{Archive: k.archive}, k.env)
		cancel()
		st := k.state0()
		if code != UpgradeOK && (st == nil || st.Ended) {
			t.Fatalf("cancel at call %d (%s): exit %d and the run is closed: %+v\n%s", at, k.log[at-1], code, st, k.out)
		}
		for _, l := range k.log {
			if strings.Contains(l, "script") && strings.Contains(l, " 26.11.0@") {
				t.Fatalf("cancel at call %d (%s): the previous release was driven: %q", at, k.log[at-1], l)
			}
		}
		k.cancel, k.cancelAt = nil, 0
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
			t.Fatalf("cancel at call %d (%s): the rerun ended with %d\n%s", at, k.log[at-1], code, k.out)
		}
		if k.link() != "26.12.0" || !k.state0().Ended || k.state0().State != "ok" {
			t.Errorf("cancel at %d: link %s state %+v", at, k.link(), k.state0())
		}
	}
}

// C3-R1-8: a kill or a Ctrl-C anywhere in a run whose end test fails (so the automatic rollback runs) is finished by the same command:
// the old release is in use, healthy, once, with both notes written. The rerun does not judge a link that has moved already.
// Mutation: not writing RollingBack before doRollback leaves a rerun that runs the new release's steps with the link on the old one.
func TestRollbackPathKilledOrInterruptedAtEachCall(t *testing.T) {
	setup := func() *upKit {
		k := newUpKit(t)
		k.readyFails = func(link string) bool { return link == "26.12.0" }
		return k
	}
	probe := setup()
	if code := probe.upgrade(UpgradeConfig{}); code != UpgradeRolledBack {
		t.Fatalf("exit %d\n%s", code, probe.out)
	}
	total := probe.ticks
	for _, mode := range []string{"kill", "cancel"} {
		for at := 1; at <= total; at++ {
			k := setup()
			ctx, cancel := context.WithCancel(context.Background())
			if mode == "kill" {
				k.killAt = at
			} else {
				k.cancel, k.cancelAt = cancel, at
			}
			func() {
				defer func() {
					if r := recover(); r != nil && r != errKilled {
						panic(r)
					}
				}()
				Upgrade(ctx, UpgradeConfig{Archive: k.archive}, k.env)
			}()
			cancel()
			k.killAt, k.cancel, k.cancelAt = 0, nil, 0
			code := k.upgrade(UpgradeConfig{})
			label := fmt.Sprintf("%s at call %d (%s)", mode, at, k.log[at-1])
			if code != UpgradeRolledBack {
				t.Fatalf("%s: the rerun ended with %d\n%s", label, code, k.out)
			}
			st := k.state0()
			if k.link() != "26.11.0" || k.versions().Panel != "26.11.0" || !st.Ended || !st.RolledBack || st.RollingBack != "" {
				t.Errorf("%s: link %s versions %+v state %+v", label, k.link(), k.versions(), st)
			}
			if !st.NoteWritten(EventReleaseUpgraded) || !st.NoteWritten(EventReleaseRolledBack) {
				t.Errorf("%s: notes %v", label, st.Notes)
			}
			if n := k.count("note release.rolled_back"); n > 2 {
				t.Errorf("%s: the note was written %d times", label, n)
			}
		}
	}
}

// C3-SEC-5: a run that is open is continued with the flags it was started with. A rerun with another set is refused with nothing done, so
// `--nodes-only` cannot end a run whose stack is stopped as "ok", and `--skip-node` cannot leave a node behind without the preflight.
// Mutation: reading r.cfg.NodesOnly again in steps() ends the first rerun with exit 0.
func TestResumedRunRefusesOtherFlags(t *testing.T) {
	probe := newUpKit(t)
	probe.upgrade(UpgradeConfig{})
	at := probe.index("script stop-apps") + 1
	k := newUpKit(t)
	k.killAt = at
	func() {
		defer func() { _ = recover() }()
		k.upgrade(UpgradeConfig{})
	}()
	k.killAt = 0
	before := len(k.log)
	for _, cfg := range []UpgradeConfig{{NodesOnly: true}, {Skip: []string{"node-a"}, Yes: true}} {
		k.out.Reset()
		if code := k.upgrade(cfg); code != UpgradeRefused || !strings.Contains(k.out.String(), "flags_differ") {
			t.Fatalf("%+v: exit %d, %q", cfg, code, k.out)
		}
		if len(k.log) != before || k.state0().Ended {
			t.Errorf("%+v: something ran or the run was closed: %v", cfg, k.log[before:])
		}
	}
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK || k.link() != "26.12.0" {
		t.Fatalf("the same command: exit %d\n%s", code, k.out)
	}
	// A nodes-only run that is resumed stays nodes-only (the flag is in upgrade.json).
	n := newUpKit(t)
	n.killAt = n.ticks + 3
	func() {
		defer func() { _ = recover() }()
		n.upgrade(UpgradeConfig{NodesOnly: true})
	}()
	n.killAt = 0
	if code := n.upgrade(UpgradeConfig{}); code != UpgradeRefused {
		t.Fatalf("a nodes-only run resumed as a full run: exit %d\n%s", code, n.out)
	}
}

// C3-R1-7 and C3-SEC-4: --skip-node is checked, printed with the node's last version, asked, and a node that still serves is refused.
// Mutation: dropping CheckSkips from the preflight lets the unknown id and the healthy node through.
func TestUpgradeSkipNodeIsCheckedPrintedAndAsked(t *testing.T) {
	down := func(k *upKit, running uint64) {
		age := int64(900)
		k.fleet.nodes[0].HeartbeatAgeS = &age
		k.fleet.nodes[0].RunningVersion = &running
	}
	t.Run("unknown id", func(t *testing.T) {
		k := newUpKit(t)
		if code := k.upgrade(UpgradeConfig{Skip: []string{"node-zz"}, Yes: true}); code != UpgradeRefused || !strings.Contains(k.out.String(), "unknown_node") {
			t.Fatalf("exit %d, %q", code, k.out)
		}
	})
	t.Run("a node that still serves", func(t *testing.T) {
		k := newUpKit(t)
		if code := k.upgrade(UpgradeConfig{Skip: []string{"node-a"}, Yes: true}); code != UpgradeRefused || !strings.Contains(k.out.String(), "skip_healthy") {
			t.Fatalf("exit %d, %q", code, k.out)
		}
		if k.link() != "26.11.0" || k.index("raise") >= 0 {
			t.Errorf("something ran: %v", k.log)
		}
	})
	t.Run("printed and asked", func(t *testing.T) {
		k := newUpKit(t)
		down(k, 5)
		asked := 0
		k.env.Confirm = func(q string) (bool, error) { asked++; return false, nil }
		if code := k.upgrade(UpgradeConfig{Skip: []string{"node-a"}}); code != UpgradeRefused || !strings.Contains(k.out.String(), "skip_not_confirmed") || asked != 1 {
			t.Fatalf("declined: exit %d, asked %d, %q", code, asked, k.out)
		}
		if out := k.out.String(); !strings.Contains(out, "skipped: node node-a (node-a), running version 5") || !strings.Contains(out, "more than one bundle behind") {
			t.Errorf("the skipped node is not described: %q", out)
		}
		if k.link() != "26.11.0" || k.state0() != nil {
			t.Error("a declined skip changed something")
		}
		k.env.Confirm = func(q string) (bool, error) { asked++; return true, nil }
		if code := k.upgrade(UpgradeConfig{Skip: []string{"node-a"}}); code != UpgradeOK || asked != 2 {
			t.Fatalf("accepted: exit %d, asked %d\n%s", code, asked, k.out)
		}
		if st := k.state0(); len(st.Skip) != 1 || st.Skip[0] != "node-a" {
			t.Errorf("the skip is not in the state: %+v", st)
		}
	})
	t.Run("yes needs no answer", func(t *testing.T) {
		k := newUpKit(t)
		down(k, 6)
		if code := k.upgrade(UpgradeConfig{Skip: []string{"node-a"}, Yes: true}); code != UpgradeOK {
			t.Fatalf("exit %d\n%s", code, k.out)
		}
		if strings.Contains(k.out.String(), "more than one bundle behind") {
			t.Error("a node one bundle behind was called behind")
		}
	})
}

// C3-R1-3: the node phase needs a node bundle at the release's node_version, staged or active. A node row at another version, or one
// that is not taken, raises nothing.
// Mutation: accepting any staged or active node row (the install's test) lets the first two rows raise the nodes for version 7.
func TestUpgradeNeedsTheNodeBundleAtNodeVersion(t *testing.T) {
	for name, rows := range map[string]string{
		"a row at 5 only":    `[{"kind":"node","version":5,"state":"active"}]`,
		"a row at 7 refused": `[{"kind":"node","version":5,"state":"active"},{"kind":"node","version":7,"state":"failed"}]`,
	} {
		k := newUpKit(t)
		k.bundleRows = rows
		code := k.upgrade(UpgradeConfig{})
		if code != UpgradeFailed || k.index("raise") >= 0 || k.link() != "26.11.0" || fmt.Sprint(k.lastRun().Detail["error"]) != "no_node_bundle" {
			t.Errorf("%s: exit %d, link %s, %v, %v", name, code, k.link(), k.log, k.lastRun().Detail)
		}
	}
}

// C3-R1-5 and C3-SEC-6: a release with no min_from can be reached from any release.
// Mutation: comparing the empty name makes every upgrade to it refuse with min_from.
func TestUpgradeWithAnEmptyMinFrom(t *testing.T) {
	k := newUpKit(t)
	k.archive = k.tk.k.releaseArchiveAt(t, upFiles(k.tk, "26.12.0", "", 178, true), installNow.Add(-2*time.Hour), 1)
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
}

// C3-SEC-8: a file that the preflight refuses leaves nothing under releases/.
// Mutation: dropping Unstage leaves 26.12.0 there, where a later rollback could take it for the previous release.
func TestRefusedFileLeavesNoReleaseBehind(t *testing.T) {
	k := newUpKit(t)
	k.free = 1
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeRefused {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	ents, _ := os.ReadDir(k.tk.tree.releases())
	for _, e := range ents {
		if e.Name() != "26.11.0" {
			t.Errorf("%s was left under releases/", e.Name())
		}
	}
	// The same file with room is staged and runs.
	k.free = 100
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
}

// C3-SEC-3: `ctrlz rollback` during an upgrade that has not moved the panel is refused: the panel is on the release it was, and going
// back would take it below that one. The open upgrade is untouched and its own command goes on.
// Mutation: dropping the refusal rolls the panel to the release before 26.11.0 (here: none, so no_previous), so the first check fails.
func TestRollbackRefusesAnUpgradeThatHasNotMovedThePanel(t *testing.T) {
	probe := newUpKit(t)
	probe.upgrade(UpgradeConfig{})
	k := newUpKit(t)
	k.killAt = probe.index("applyhost") + 1
	func() {
		defer func() { _ = recover() }()
		k.upgrade(UpgradeConfig{})
	}()
	k.killAt = 0
	k.out.Reset()
	if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeRefused || !strings.Contains(k.out.String(), "upgrade_open_not_switched") {
		t.Fatalf("exit %d, %q", code, k.out)
	}
	if st := k.state0(); st.Ended || st.Kind != string(opsrec.KindUpgrade) || k.link() != "26.11.0" {
		t.Errorf("the open upgrade was touched: %+v", st)
	}
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
		t.Fatalf("the upgrade goes on: exit %d\n%s", code, k.out)
	}
}

// After the panel moved, an open upgrade is rolled back by the command to the release it came from, and its row is closed as failed.
func TestRollbackOfAnOpenUpgradeThatMovedThePanel(t *testing.T) {
	probe := newUpKit(t)
	probe.upgrade(UpgradeConfig{})
	k := newUpKit(t)
	k.killAt = probe.index("script data") + 1
	func() {
		defer func() { _ = recover() }()
		k.upgrade(UpgradeConfig{})
	}()
	k.killAt = 0
	if k.link() != "26.12.0" {
		t.Fatalf("the link is %s", k.link())
	}
	k.out.Reset()
	if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeOK {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	if k.link() != "26.11.0" || k.versions().Panel != "26.11.0" {
		t.Errorf("link %s versions %+v", k.link(), k.versions())
	}
	failed := false
	for _, r := range k.rec.runs {
		if r.Kind == opsrec.KindUpgrade && r.State == opsrec.StateFailed {
			failed = true
		}
	}
	if !failed {
		t.Error("the open upgrade's row was not closed")
	}
}

// A rollback command killed at any call is finished by the same command, once.
// Mutation: not writing RollingBack before doRollback plans a second rollback from the moved link, one release further back (here
// no_previous, so the rerun ends with 8).
func TestRollbackCommandKilledAtEachCallAndRunAgain(t *testing.T) {
	setup := func() *upKit {
		k := newUpKit(t)
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
			t.Fatalf("the upgrade: %d\n%s", code, k.out)
		}
		k.log, k.ticks = nil, 0
		return k
	}
	probe := setup()
	if code := Rollback(context.Background(), RollbackConfig{}, probe.env); code != UpgradeOK {
		t.Fatalf("exit %d\n%s", code, probe.out)
	}
	for at := 1; at <= probe.ticks; at++ {
		k := setup()
		k.killAt = at
		func() {
			defer func() {
				if r := recover(); r != nil && r != errKilled {
					panic(r)
				}
			}()
			Rollback(context.Background(), RollbackConfig{}, k.env)
		}()
		k.killAt = 0
		if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeOK {
			t.Fatalf("kill at call %d (%s): the rerun ended with %d\n%s", at, k.log[at-1], code, k.out)
		}
		if k.link() != "26.11.0" || k.versions().Panel != "26.11.0" || !k.state0().Ended || k.state0().State != "ok" {
			t.Errorf("kill at %d: link %s state %+v", at, k.link(), k.state0())
		}
	}
}

// C3-SEC-2: the tree is 0755 and 0644 whatever the umask of root is.
// Mutation: dropping the chmods of unpackReader leaves 0750 and 0640 under umask 027.
func TestStageSetsTheModesWhateverTheUmask(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a Windows file has no mode that means anything")
	}
	old := osUmask(0o077)
	defer osUmask(old)
	tk := newTreeKit(t)
	kr := tk.stage(t, "26.12.0", time.Hour, 1, 0)
	err := filepath.WalkDir(kr.Dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		want := os.FileMode(0o644)
		if d.IsDir() {
			want = 0o755
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s is %v, want %v", p, fi.Mode().Perm(), want)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// C3-SEC-10: the file is staged only if it has the bytes that were hashed to name the run.
// Mutation: not comparing the hash after the unpack stages the other file.
func TestStageFileRefusesAFileThatIsNotTheHashedOne(t *testing.T) {
	tk := newTreeKit(t)
	arch := tk.k.releaseArchiveAt(t, tk.files("26.12.0"), installNow.Add(-time.Hour), 1)
	f, err := os.Open(arch)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sha, err := hashFile(f)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := tk.tree.StageFile(f, strings.Repeat("0", 64), tk.root, tk.now, 0); !errors.Is(err, ErrArchiveChanged) {
		t.Fatalf("a wrong hash: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tk.tree.releases(), "26.12.0")); err == nil {
		t.Error("the refused file was staged")
	}
	k, created, err := tk.tree.StageFile(f, sha, tk.root, tk.now, 0)
	if err != nil || !created {
		t.Fatalf("the right hash: %v, created %v", err, created)
	}
	if _, created, err := tk.tree.StageFile(f, sha, tk.root, tk.now, 0); err != nil || created {
		t.Errorf("the second stage: %v, created %v", err, created)
	}
	tk.tree.Unstage(k)
	if _, err := os.Stat(k.Dir); err == nil {
		t.Error("Unstage left the release")
	}
}

// C3-SEC-9: a node above the release's node version is not asked for a version below it.
// Mutation: comparing with == raises it, the database refuses, and the run stops at a node that is fine.
func TestNodePhaseLeavesANodeAboveTheVersion(t *testing.T) {
	f := newFleet()
	f.add(1, "", 9)
	f.add(2, "", 7)
	if err := NodePhase(context.Background(), f, 8, nil, f.clock(), say); err != nil {
		t.Fatal(err)
	}
	if len(f.raises) != 1 || f.raises[0] != "node-b" {
		t.Errorf("raised %v", f.raises)
	}
}

// C3-R1-4 at the level of the phase: a node that failed this version and keeps saying so is cleared before it is asked.
func TestNodePhaseClearsAStaleFailureBeforeTheRaise(t *testing.T) {
	f := newFleet()
	n := f.add(1, "", 7)
	n.failsAfter = 20 * time.Second
	if err := NodePhase(context.Background(), f, 8, nil, f.clock(), say); err == nil {
		t.Fatal("the failing node passed")
	}
	n.failsAfter = 0
	if err := NodePhase(context.Background(), f, 8, nil, f.clock(), say); err != nil {
		t.Fatalf("the second phase: %v", err)
	}
	if len(f.clears) != 1 || len(f.raises) != 2 {
		t.Errorf("clears %v, raises %v", f.clears, f.raises)
	}
}

// C3-SEC-7: a probe that never returns is cut at its own timeout, so the run reaches its deadline and fails (and rolls back) instead of
// waiting for ever. Mutation: calling the probe with ctx unchanged blocks this test.
func TestCheckServicesCutsAProbeThatNeverReturns(t *testing.T) {
	r := goodRig()
	env := r.env()
	env.ProbeTimeout = 20 * time.Millisecond
	env.HubSPKI = func(ctx context.Context) ([]byte, error) { <-ctx.Done(); return nil, ctx.Err() }
	done := make(chan error, 1)
	go func() { done <- CheckServices(context.Background(), env) }()
	select {
	case err := <-done:
		var hf *HealthFailure
		if !errors.As(err, &hf) || len(hf.Checks) != 1 || hf.Checks[0] != "hub" {
			t.Fatalf("got %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("CheckServices did not return")
	}
}

// C3-SEC-7: the hub pin is read from a plain file only, without following a link, and for a few seconds. The script is run by the host on
// a volume the hub's container writes.
func TestHubPinVerbReadsAPlainFileOnly(t *testing.T) {
	b, err := os.ReadFile("upgradescript/host-upgrade.sh")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{`[ ! -L "$f" ]`, `[ ! -L "$src" ]`, "iflag=nofollow", "timeout 10", "timeout 10 docker compose", "timeout 10 docker inspect"} {
		if !strings.Contains(s, want) {
			t.Errorf("host-upgrade.sh lacks %q", want)
		}
	}
	if strings.Contains(s, "head -c 256") {
		t.Error("hub-pin reads the file with head, which follows a link and waits on a FIFO")
	}
}

// C3-W22R3-2: the hub-pin read is a probe too. A docker call behind it that never returns is cut at the probe's timeout, in the end test
// (HealthEnv.HubPin takes the probe's context) and in the two reads the run makes itself (hubPinOf), so the run reaches its deadline and the
// rollback after it. Mutation: handing the run's own context on blocks both.
func TestHubPinReadIsBoundedByTheProbeTimeout(t *testing.T) {
	r := goodRig()
	env := r.env()
	env.ProbeTimeout = 20 * time.Millisecond
	env.HubPin = func(ctx context.Context) ([]byte, error) { <-ctx.Done(); return nil, ctx.Err() }
	done := make(chan error, 1)
	go func() { done <- CheckServices(context.Background(), env) }()
	select {
	case err := <-done:
		var hf *HealthFailure
		if !errors.As(err, &hf) || len(hf.Checks) != 1 || hf.Checks[0] != "hub" {
			t.Fatalf("got %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("CheckServices did not return")
	}

	up := UpgradeEnv{Health: HealthEnv{ProbeTimeout: 20 * time.Millisecond},
		HubPin: func(ctx context.Context, _ string) ([]byte, error) { <-ctx.Done(); return nil, ctx.Err() }}
	got := make(chan error, 1)
	go func() { _, err := up.hubPinOf(context.Background(), "/opt/ctrlz/releases/26.12.0"); got <- err }()
	select {
	case err := <-got:
		if err == nil {
			t.Fatal("a pin read that was cut returned no error")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("hubPinOf did not return")
	}
}

// C3-W22R3-3: Ctrl-C during step 7 (the import of the release's bundles) leaves the run open at that step; the same command takes the
// bundles and ends it. Before, the step ended ok on a dead context, the run ended ok with no schema, no judgement and no notes, and the
// same file again said "in use already" while the bundles were never taken.
// Mutation: dropping the context checks after the import and before the end leaves the run closed and the second import never made.
func TestInterruptDuringTheFinishStepLeavesTheRunOpen(t *testing.T) {
	// A release that carries a filters bundle besides its node bundle, which the panel holds: the only import of the run is step 7's.
	withBundle := func() *upKit {
		k := newUpKit(t)
		files := upFiles(k.tk, "26.12.0", "26.11.0", 178, true)
		files["bundles/filters-3.ctrlz"] = "f"
		k.archive = k.tk.k.releaseArchiveAt(t, files, installNow.Add(-2*time.Hour), 1)
		k.bundleRows = `[{"kind":"node","version":7,"state":"active"}]`
		return k
	}
	probe := withBundle()
	if code := probe.upgrade(UpgradeConfig{}); code != UpgradeOK {
		t.Fatal(code)
	}
	finishImport := -1
	for i, l := range probe.log {
		if l == "import" {
			finishImport = i
		}
	}
	if finishImport < 0 || finishImport < probe.index("script apps") {
		t.Fatalf("no import in step 7:\n%s", strings.Join(probe.log, "\n"))
	}
	for _, at := range []int{finishImport + 1} {
		k := withBundle()
		ctx, cancel := context.WithCancel(context.Background())
		k.cancel, k.cancelAt = cancel, at
		code := Upgrade(ctx, UpgradeConfig{Archive: k.archive}, k.env)
		cancel()
		st := k.state0()
		if code == UpgradeOK || st == nil || st.Ended {
			t.Fatalf("cancel at call %d (%s): exit %d, run %+v\n%s", at, k.log[at-1], code, st, k.out)
		}
		if !strings.Contains(k.out.String(), "interrupted") {
			t.Errorf("cancel at call %d: nothing says the run was cut:\n%s", at, k.out)
		}
		imports := k.count("import")
		k.cancel, k.cancelAt = nil, 0
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
			t.Fatalf("cancel at call %d: the rerun ended with %d\n%s", at, code, k.out)
		}
		st = k.state0()
		if !st.Ended || st.State != "ok" || !st.StepDone(opsrec.StepFinish) || !st.NoteWritten(EventReleaseUpgraded) {
			t.Errorf("cancel at call %d: the rerun left %+v", at, st)
		}
		if k.count("import") <= imports {
			t.Errorf("the rerun took no bundle: %d imports before, %d after", imports, k.count("import"))
		}
	}
}

// C3-W22R3-4: a release whose min_version is above the release in use closes the way back at the switch, even the automatic one. The
// preflight says so before anything moves and asks; --yes answers it. A release whose floor is at or below the release in use asks nothing.
// Mutation: dropping checkWayBack from the preflight lets the first two rows run and change the host.
func TestPreflightSaysTheWayBackClosesAtTheSwitch(t *testing.T) {
	above := manifest.VersionNumber(installNow.Add(-3*time.Hour).Unix()) + 1 // one above the release in use (26.11.0)
	t.Run("declined", func(t *testing.T) {
		k := newUpKitMin(t, above)
		asked := 0
		k.env.Confirm = func(string) (bool, error) { asked++; return false, nil }
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeRefused || asked != 1 || !strings.Contains(k.out.String(), "min_version_not_confirmed") {
			t.Fatalf("exit %d, asked %d, %q", code, asked, k.out)
		}
		if out := k.out.String(); !strings.Contains(out, "forbids going back") || !strings.Contains(out, "closed") {
			t.Errorf("the closing is not said: %q", out)
		}
		if k.link() != "26.11.0" || k.index("backup") >= 0 || k.state0() != nil {
			t.Errorf("a refused preflight changed something: %v", k.log)
		}
	})
	t.Run("no way to ask", func(t *testing.T) {
		k := newUpKitMin(t, above)
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeRefused || !strings.Contains(k.out.String(), "min_version_not_confirmed") {
			t.Fatalf("exit %d, %q", code, k.out)
		}
	})
	t.Run("yes", func(t *testing.T) {
		k := newUpKitMin(t, above)
		if code := k.upgrade(UpgradeConfig{Yes: true}); code != UpgradeOK || !strings.Contains(k.out.String(), "forbids going back") {
			t.Fatalf("exit %d\n%s", code, k.out)
		}
	})
	t.Run("accepted", func(t *testing.T) {
		k := newUpKitMin(t, above)
		k.env.Confirm = func(string) (bool, error) { return true, nil }
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
			t.Fatalf("exit %d\n%s", code, k.out)
		}
	})
	t.Run("a floor at the release in use asks nothing", func(t *testing.T) {
		k := newUpKitMin(t, above-1)
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK || strings.Contains(k.out.String(), "forbids going back") {
			t.Fatalf("exit %d\n%s", code, k.out)
		}
	})
	t.Run("nodes only moves no panel and asks nothing", func(t *testing.T) {
		k := newUpKitMin(t, above)
		if code := k.upgrade(UpgradeConfig{NodesOnly: true}); code != UpgradeOK || strings.Contains(k.out.String(), "forbids going back") {
			t.Fatalf("exit %d\n%s", code, k.out)
		}
	})
}

// C3-W22R3-5: the T of a restore line is the second before the release being left went in use, however many runs lie between. After a
// rollback command that closed after its leading migrate (exit 8) the next `ctrlz rollback` prints the same T and the last day; and after
// two upgrades and a rollback, a second rollback prints the second before the first upgrade (when the release in use went in use), not
// the second before the upgrade that was undone.
// Mutation: taking SwitchedAt of the run before only when its To is the release in use prints no T in the first case, and the switch of
// the undone upgrade in the second.
func TestRestoreLineOfARepeatedOrChainedRollbackCountsFromTheReleaseInUse(t *testing.T) {
	stamp := func(k *upKit, at time.Time) { k.env.Now = func() time.Time { return at } }
	t.Run("repeat after a rollback that closed after its migrate", func(t *testing.T) {
		k := killedAt(t, "script apps")
		k.afterScript = func(verb, rel string) {
			if verb == "migrate" && rel == "26.12.0" {
				k.minCode = 178
			}
		}
		if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeWayBackClosed {
			t.Fatalf("the first rollback: exit %d\n%s", code, k.out)
		}
		first := restoreLineOf(k.out.String())
		if first == "" || strings.Contains(first, "<the second") {
			t.Fatalf("the first line %q", first)
		}
		k.out.Reset()
		if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeWayBackClosed {
			t.Fatalf("the repeat: exit %d\n%s", code, k.out)
		}
		if got := restoreLineOf(k.out.String()); got != first || !strings.Contains(k.out.String(), "stays open until") {
			t.Errorf("the repeat printed %q, want %q and the last day\n%s", got, first, k.out)
		}
	})
	t.Run("two upgrades and a rollback", func(t *testing.T) {
		k := newUpKit(t)
		t1 := installNow.Add(10 * time.Hour)
		t2 := installNow.Add(20 * time.Hour)
		t3 := installNow.Add(30 * time.Hour)
		stamp(k, t1)
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
			t.Fatalf("the first upgrade: %d\n%s", code, k.out)
		}
		// 26.13.0 is a third release, built after 26.12.0.
		a := k.tk.k.releaseArchiveAt(t, upFiles(k.tk, "26.13.0", "26.0.0", 179, false), installNow.Add(-time.Hour), 1)
		stamp(k, t2)
		if code := k.upgrade(UpgradeConfig{Archive: a}); code != UpgradeOK {
			t.Fatalf("the second upgrade: %d\n%s", code, k.out)
		}
		stamp(k, t3)
		if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeOK || k.link() != "26.12.0" {
			t.Fatalf("the rollback to 26.12.0: exit %d, link %s\n%s", code, k.link(), k.out)
		}
		// The floor is above what 26.11.0 (code 170) reads and within what 26.12.0 reads: the way to 26.11.0 is closed by min_code.
		k.minCode = 175
		k.out.Reset()
		if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeWayBackClosed {
			t.Fatalf("the second rollback: exit %d\n%s", code, k.out)
		}
		want := "--to " + t1.Add(-time.Second).UTC().Format(opsrec.TimeLayout) + " --last-worked TIME --identity FILE"
		if got := restoreLineOf(k.out.String()); !strings.HasSuffix(got, want) {
			t.Errorf("the line %q does not end with %q (the second before 26.12.0 went in use)", got, want)
		}
	})
}

// restoreLineOf is the restore line a closed way back printed, or "".
func restoreLineOf(out string) string {
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "the way back is a restore: ") {
			return strings.TrimPrefix(l, "the way back is a restore: ")
		}
	}
	return ""
}

// J46-host3-1: the ClickHouse half is retried only when it may have started. A failed bootstrap repair, or a migrate verb that says it
// ended before migrate-analytics, leaves ClickHouse as it was: no retry, and no later warning of missing views. A run killed inside the
// verb, and then run again with a migrate that stops early, still retries: the first attempt may have got there. Mutations: the mark
// written with MigrateStarted; the exit code not read; the mark of an earlier attempt taken back.
func TestAClickHouseMigrationThatNeverStartedIsNotRetried(t *testing.T) {
	const retry = "script migrate-analytics 26.12.0@"
	early := &ExitError{Name: "sh", Code: upgradescript.ExitBeforeAnalytics}
	for _, c := range []struct {
		fail string
		err  error
	}{
		{"bootstrap-repair@26.12.0", errors.New("verb failed")},
		{"migrate@26.12.0", early},
	} {
		k := newUpKit(t)
		k.failScript = map[string]error{c.fail: c.err, "migrate-analytics@26.12.0": errors.New("verb failed")}
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeRolledBack || k.link() != "26.11.0" {
			t.Fatalf("%s: exit %d, link %s\n%s", c.fail, code, k.link(), strings.Join(k.log, "\n"))
		}
		if n := k.count(retry); n != 0 || strings.Contains(k.out.String(), "statistics views may be missing") {
			t.Errorf("%s: %d retries:\n%s", c.fail, n, k.out)
		}
		if st := k.state0(); st.CutMigration() != "" || !st.MigrateStarted {
			t.Errorf("%s: the state says cut %q, schema touched %v", c.fail, st.CutMigration(), st.MigrateStarted)
		}
	}
	// By command, after a run killed before the verb: nothing to retry either.
	b := killedAt(t, "script bootstrap-repair")
	if code := Rollback(context.Background(), RollbackConfig{}, b.env); code != UpgradeOK || b.count(retry) != 0 {
		t.Errorf("killed in the repair: exit %d, %d retries\n%s", code, b.count(retry), b.out)
	}
	k := killedAt(t, "script migrate")
	k.failScript = map[string]error{"migrate@26.12.0": early}
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeRolledBack || k.count(retry) != 1 {
		t.Errorf("killed inside the verb and run again: exit %d, %d retries\n%s", code, k.count(retry), strings.Join(k.log, "\n"))
	}
}
