package hostops

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

// Tests of the review of lane C3 (round 2): each names the finding it holds and the mutation that makes it fail.

// killedAt runs the upgrade of a fresh kit until the outside call that has the log prefix, and lets it die there.
func killedAt(t *testing.T, prefix string) *upKit {
	t.Helper()
	probe := newUpKit(t)
	if code := probe.upgrade(UpgradeConfig{}); code != UpgradeOK {
		t.Fatalf("the probe: exit %d\n%s", code, probe.out)
	}
	k := newUpKit(t)
	k.killAt = probe.index(prefix) + 1
	func() {
		defer func() {
			if r := recover(); r != nil && r != errKilled {
				panic(r)
			}
		}()
		k.upgrade(UpgradeConfig{})
	}()
	k.killAt = 0
	k.out.Reset()
	k.log, k.ticks = nil, 0
	return k
}

// C3-R2-1: gen-secrets is the script of the NEW release. Compose.Do would run /opt/ctrlz/current, which is still the old release when the
// step runs, and the old release's gen-secrets.sh does not know a secret that the new one added.
// Mutation: calling env.Compose.Do(ctx, "gen-secrets", ...) again logs "compose gen-secrets" and no "gen-secrets 26.12.0@26.11.0".
func TestGenSecretsRunsTheNewReleasesScriptBeforeTheLinkMoves(t *testing.T) {
	k := newUpKit(t)
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	if k.count("gen-secrets 26.12.0@26.11.0") != 1 || k.count("gen-secrets 26.11.0") != 0 || k.count("compose gen-secrets") != 0 {
		t.Errorf("gen-secrets ran wrong:\n%s", strings.Join(k.log, "\n"))
	}
	if k.index("gen-secrets") > k.index("script stop-apps") {
		t.Error("gen-secrets ran after the stack was stopped")
	}
	// A failure there is a failure before the link: nothing is rolled back, the old release is untouched.
	f := newUpKit(t)
	f.failScript = map[string]error{"gen-secrets": errors.New("no")}
	if code := f.upgrade(UpgradeConfig{}); code != UpgradeFailed || f.link() != "26.11.0" || f.count("script stop-apps") != 0 {
		t.Errorf("a failing gen-secrets: exit %d, link %s\n%s", code, f.link(), strings.Join(f.log, "\n"))
	}
}

// C3-R2-2 and C3-SEC-R2-2: a run started again after the link moved judges its way back from the release it came from. With Postgres down
// and the migrate not done, the floor is taken to be at most that release's code: exit 7 and the old release up, as for a run that never died.
// Mutation: taking r.current from the link makes the fallback fail ("the way back could not be judged", exit 1, apps stopped).
func TestResumedRunRollsBackFromItsOwnRelease(t *testing.T) {
	k := killedAt(t, "script data")
	if k.link() != "26.12.0" {
		t.Fatalf("the link is %s", k.link())
	}
	k.failScript = map[string]error{"data@26.12.0": errors.New("verb failed")}
	k.psqlErr = errors.New("psql: connection refused")
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeRolledBack {
		t.Fatalf("exit %d\n%s\n%s", code, k.out, strings.Join(k.log, "\n"))
	}
	if k.link() != "26.11.0" || k.versions().Panel != "26.11.0" {
		t.Errorf("link %s, versions %+v", k.link(), k.versions())
	}
	if !strings.Contains(k.out.String(), "putting release 26.11.0 back in use") {
		t.Errorf("the line names the wrong release: %q", k.out)
	}
	if k.count("script migrate 26.12.0@") != 0 {
		t.Errorf("the failed release's migrate ran:\n%s", strings.Join(k.log, "\n"))
	}
}

// C3-SEC-R2-4: a resume refuses a link that is not where the run left it, and a release it came from that is no longer kept.
// Mutation: dropping the check lets the resume bring up 26.12.0's stack under a link that names another release.
func TestResumeRefusesALinkThatMoved(t *testing.T) {
	k := killedAt(t, "script data")
	// A link on From is the state of a kill between SwitchedAt and the switch, which is allowed; a link on a third release is not (what a
	// `restore full --release` or a hand edit leaves).
	third := k.tk.k.releaseArchiveAt(t, upFiles(k.tk, "26.11.5", "26.0.0", 171, false), installNow.Add(-150*time.Minute), 1)
	if _, err := k.tk.tree.Stage(third, k.tk.root, k.tk.now, 0); err != nil {
		t.Fatal(err)
	}
	if err := k.tk.tree.Switch("26.11.5"); err != nil {
		t.Fatal(err)
	}
	before := k.state0()
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeRefused || !strings.Contains(k.out.String(), "link_moved") {
		t.Fatalf("exit %d, %q", code, k.out)
	}
	if k.count("script ") != 0 || k.link() != "26.11.5" || k.state0().Ended || k.state0().From != before.From {
		t.Errorf("the refused resume did something: %v", k.log)
	}
}

// C3-R2-3: the automatic rollback goes to the release the run came from, not to the highest kept release below the target. A release B that a
// hand rollback left kept sits between A and C; an upgrade A to C that fails after the switch must end on A.
// Mutation: choosing the highest kept release below the target puts the host on 26.11.5.
func TestAutomaticRollbackGoesToTheReleaseTheRunCameFrom(t *testing.T) {
	k := newUpKit(t)
	b := k.tk.k.releaseArchiveAt(t, upFiles(k.tk, "26.11.5", "26.0.0", 171, false), installNow.Add(-150*time.Minute), 1)
	if _, err := k.tk.tree.Stage(b, k.tk.root, k.tk.now, 0); err != nil {
		t.Fatal(err)
	}
	k.failScript = map[string]error{"apps@26.12.0": errors.New("verb failed")}
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeRolledBack {
		t.Fatalf("exit %d\n%s\n%s", code, k.out, strings.Join(k.log, "\n"))
	}
	if k.link() != "26.11.0" || k.versions().Panel != "26.11.0" || k.count("script stop-apps 26.11.5") != 0 {
		t.Errorf("link %s, versions %+v:\n%s", k.link(), k.versions(), strings.Join(k.log, "\n"))
	}
	if r := k.lastRun(); r.Detail["rolled_back"] != true {
		t.Errorf("record %+v", r.Detail)
	}
}

// C3-SEC-R2-3: a kept release that is above the one in use by name is no "previous" of it, whatever its manifest says.
// Mutation: dropping the CompareVersions test of cameBefore picks 26.12.0 as the way back from the hotfix 26.11.1.
func TestPreviousReleaseAgreesInBothOrders(t *testing.T) {
	tk := newTreeKit(t)
	tk.stage(t, "26.12.0", 4*time.Hour, 1, 0)
	hot := tk.stage(t, "26.11.1", 2*time.Hour, 1, 0)
	env := UpgradeEnv{Tree: tk.tree}
	if prev, found, err := env.previousOf(hot); err != nil || found {
		t.Fatalf("previousOf = %s %v %v; want none", prev.Name, found, err)
	}
	old := tk.stage(t, "26.11.0", 5*time.Hour, 1, 0)
	if prev, found, err := env.previousOf(hot); err != nil || !found || prev.Name != old.Name {
		t.Fatalf("previousOf = %s %v %v; want 26.11.0", prev.Name, found, err)
	}
}

// C3-SEC-R2-3: a file whose release has the name of another intact kept release is refused, and that release stays.
// Mutation: the old RemoveAll before the preflight takes the kept release away.
func TestStageKeepsAnIntactReleaseOfTheSameName(t *testing.T) {
	tk := newTreeKit(t)
	kept := tk.stage(t, "26.12.0", 3*time.Hour, 1, 0)
	other := tk.k.releaseArchiveAt(t, tk.files("26.12.0"), installNow.Add(-time.Hour), 1)
	if _, err := tk.tree.Stage(other, tk.root, tk.now, 0); !errors.Is(err, ErrReleaseNameTaken) {
		t.Fatalf("Stage = %v", err)
	}
	again, err := tk.tree.Read("26.12.0")
	if err != nil || again.Manifest.Version != kept.Manifest.Version || tk.tree.VerifyKept(again) != nil {
		t.Errorf("the kept release changed: %v", err)
	}
}

// C3-SEC-R2-1 and C3-R2-5: `ctrlz rollback` of an open upgrade that moved the link and did not migrate does not run the failed release's
// migrate, and does not need a readable floor.
// Mutation: leadMigrate true for every rollback command runs "script migrate 26.12.0" first.
func TestManualRollbackOfAnUnmigratedUpgradeRunsNoMigrate(t *testing.T) {
	for _, psqlDown := range []bool{false, true} {
		k := killedAt(t, "script data")
		if psqlDown {
			k.psqlErr = errors.New("psql: connection refused")
		}
		if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeOK {
			t.Fatalf("psql down %v: exit %d\n%s\n%s", psqlDown, code, k.out, strings.Join(k.log, "\n"))
		}
		if k.link() != "26.11.0" || k.versions().Panel != "26.11.0" || k.count("script migrate 26.12.0@") != 0 {
			t.Errorf("psql down %v: link %s:\n%s", psqlDown, k.link(), strings.Join(k.log, "\n"))
		}
		if k.count("script migrate 26.11.0@26.11.0") != 1 {
			t.Errorf("the migrate of the release going back must run once:\n%s", strings.Join(k.log, "\n"))
		}
	}
}

// The same command killed at each call and run again keeps the choice it began with.
// Mutation: not storing NoLeadMigrate in the rollback state makes a rerun after the kill run the failed release's migrate.
func TestManualRollbackOfAnUnmigratedUpgradeKeepsItsChoiceAfterAKill(t *testing.T) {
	probe := killedAt(t, "script data")
	if code := Rollback(context.Background(), RollbackConfig{}, probe.env); code != UpgradeOK {
		t.Fatalf("exit %d", code)
	}
	for at := 1; at <= probe.ticks; at++ {
		k := killedAt(t, "script data")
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
			t.Fatalf("kill at call %d: the rerun ended with %d\n%s", at, code, k.out)
		}
		if k.link() != "26.11.0" || k.count("script migrate 26.12.0@") != 0 {
			t.Errorf("kill at %d: link %s\n%s", at, k.link(), strings.Join(k.log, "\n"))
		}
	}
}

// C51-1-2: a rollback of an unmigrated upgrade that fails before the switch leaves the link where it was, and its state takes the place of
// the upgrade's. The next rollback reads the upgrade's marks from it: it runs no migrate of the failed release either, and it still
// finishes a ClickHouse migration that was cut.
// Mutation: reading the marks only from a previous run of kind upgrade runs "script migrate 26.12.0".
func TestARollbackAfterAFailedRollbackStillRunsNoMigrate(t *testing.T) {
	for _, cutAt := range []string{"script data", "script migrate"} {
		k := killedAt(t, cutAt)
		for range 2 { // the marks are carried from a failed rollback to the next as often as one fails
			k.imageHeld = "bbbb2222"
			if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeFailed {
				t.Fatalf("%s: the failing rollback: exit %d\n%s", cutAt, code, k.out)
			}
			if st := k.state0(); !st.Ended || st.State != "failed" || st.Error != "image_refused" || k.link() != "26.12.0" {
				t.Fatalf("%s: link %s, state %+v", cutAt, k.link(), st)
			}
		}
		k.imageHeld = imageID
		if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeOK {
			t.Fatalf("%s: exit %d\n%s\n%s", cutAt, code, k.out, strings.Join(k.log, "\n"))
		}
		if k.link() != "26.11.0" || k.count("script migrate 26.12.0@") != 0 {
			t.Errorf("%s: link %s:\n%s", cutAt, k.link(), strings.Join(k.log, "\n"))
		}
		want := 0
		if cutAt == "script migrate" {
			want = 1
		}
		if got := k.count("script migrate-analytics 26.12.0@"); got != want {
			t.Errorf("%s: the cut ClickHouse migration ran %d times, want %d:\n%s", cutAt, got, want, strings.Join(k.log, "\n"))
		}
	}
}

// C51-1-4: a typed rollback sends what is owed for the upgrade it closed at its start and again at its end, also when it fails. The panel
// that could not take the note at the start is often up again by then.
// Mutation: ending a failed rollback command without sending leaves the note until another command is typed.
func TestAFailedRollbackSendsWhatTheClosedUpgradeOwesAtItsEnd(t *testing.T) {
	k := killedAt(t, "script data")
	k.rec.failNote = map[string]bool{"release.upgraded": true}
	k.failScript = map[string]error{"apps@26.11.0": errors.New("apps failed")}
	k.afterScript = func(verb, _ string) {
		if verb == "data" {
			k.rec.failNote = nil
		}
	}
	if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeFailed {
		t.Fatalf("exit %d\n%s\n%s", code, k.out, strings.Join(k.log, "\n"))
	}
	if st := k.state0(); !st.Ended || st.State != "failed" || st.Closed != nil {
		t.Errorf("state %+v\n%s", st, strings.Join(k.log, "\n"))
	}
	if k.count("note release.upgraded") != 2 {
		t.Errorf("the note must be tried at the start and at the end:\n%s", strings.Join(k.log, "\n"))
	}
}

// C3-SEC-R2-1, defence in depth: a migrate that raises the floor above the previous release's code closes the way back before the link moves.
// Mutation: dropping the re-read after the lead migrate switches the link and the previous release's migrate refuses the database.
func TestManualRollbackReadsTheFloorAgainAfterTheLeadMigrate(t *testing.T) {
	k := killedAt(t, "script apps") // migrate has ended: the upgrade is open, switched and migrated
	if st := k.state0(); !st.Migrated || st.SwitchedAt == "" {
		t.Fatalf("state %+v", st)
	}
	k.afterScript = func(verb, rel string) {
		if verb == "migrate" && rel == "26.12.0" {
			k.minCode = 178
		}
	}
	if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeWayBackClosed {
		t.Fatalf("exit %d\n%s\n%s", code, k.out, strings.Join(k.log, "\n"))
	}
	if k.link() != "26.12.0" || k.versions().Panel != "26.12.0" || k.count("script stop-apps 26.11.0") != 0 {
		t.Errorf("something was switched: link %s\n%s", k.link(), strings.Join(k.log, "\n"))
	}
	out := k.out.String()
	if !strings.Contains(out, "sudo ctrlz restore full --release 26.11.0 --to ") || strings.Contains(out, "<the second") {
		t.Errorf("the restore line is wrong: %q", out)
	}
	st := k.state0()
	if !st.Ended || st.State != "failed" || st.Rollback != "min_code" || st.RollingBack != "" {
		t.Errorf("state %+v", st)
	}
}

// C3-R2-4: every closed word the code gives a step failure is in the list the record accepts; a word outside it makes the failed row
// unsendable. The words are read from the source, so a new one cannot be added to the code alone.
func TestEveryStepWordIsAClosedWord(t *testing.T) {
	closed := map[string]bool{}
	for _, w := range opsrec.UpgradeErrors() {
		closed[w] = true
	}
	re := regexp.MustCompile(`(?:word|Word):\s*"([a-z_]+)"`)
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatal("no source files", err)
	}
	seen := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			seen++
			if !closed[m[1]] {
				t.Errorf("%s: the word %q is not in opsrec.UpgradeErrors", f, m[1])
			}
		}
	}
	if seen < 10 {
		t.Errorf("only %d words found: the pattern no longer matches the code", seen)
	}
}

// C3-R2-7: the baseline of open quarantines is the node's count at its own raise. A node that opened a quarantine of its own after the first
// read of the phase is not judged against the count of minutes ago.
// Mutation: taking the baseline from the listing NodePhase read first ends the phase in node_timeout.
func TestNodeBaselineIsReadAtTheRaise(t *testing.T) {
	f := newFleet()
	f.add(1, "", 7)
	late := &lateQuarantine{simFleet: f}
	if err := NodePhase(context.Background(), late, 8, nil, f.clock(), say); err != nil {
		t.Fatalf("the phase ended with %v", err)
	}
}

type lateQuarantine struct {
	*simFleet
	reads int
}

func (l *lateQuarantine) Nodes(ctx context.Context) ([]NodeInfo, error) {
	ns, err := l.simFleet.Nodes(ctx)
	l.reads++
	if l.reads > 1 {
		for i := range ns {
			ns[i].OpenQuarantine = 2
		}
	}
	return ns, err
}

// C3-R2-6: after step 6 the nodes that are not back on the hub are printed; the run still ends well.
func TestHealthStepPrintsNodesNotBackOnTheHub(t *testing.T) {
	k := newUpKit(t)
	k.afterScript = func(verb, rel string) {
		if verb == "apps" && rel == "26.12.0" {
			age := int64(300)
			k.fleet.nodes[1].HeartbeatAgeS = &age
		}
	}
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	if !strings.Contains(k.out.String(), "node node-b (node-b) is not back on the hub yet") || strings.Contains(k.out.String(), "node node-a (node-a) is not back") {
		t.Errorf("output %q", k.out)
	}
}
