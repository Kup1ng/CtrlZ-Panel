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

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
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
// Postgres down at that point the way back cannot be judged: the floor may have moved. Mutation: never recording Migrated loses the lead.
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
	if code := k2.upgrade(UpgradeConfig{}); code != UpgradeFailed || !strings.Contains(k2.out.String(), "could not be judged") {
		t.Fatalf("exit %d\n%s", code, k2.out)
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
	for _, want := range []string{`[ ! -L "$f" ]`, `[ ! -L "$src" ]`, "iflag=nofollow", "timeout 10"} {
		if !strings.Contains(s, want) {
			t.Errorf("host-upgrade.sh lacks %q", want)
		}
	}
	if strings.Contains(s, "head -c 256") {
		t.Error("hub-pin reads the file with head, which follows a link and waits on a FIFO")
	}
}
