package hostops

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// Tests of the review of lane C3 (round 3): each names the finding it holds and the mutation that makes it fail.

// archiveOf builds release ver as a file, made `ago` before the test clock.
func (k *upKit) archiveOf(ver, minFrom string, code int64, ago time.Duration) string {
	k.t.Helper()
	return k.tk.k.releaseArchiveAt(k.t, upFiles(k.tk, ver, minFrom, code, false), installNow.Add(-ago), 1)
}

func (k *upKit) kept(name string) bool {
	_, err := k.tk.tree.Read(name)
	return err == nil
}

// C3-R3-1: A runs, B fails its health check and is rolled back, then C succeeds. The way back from C goes to A, the release that ran, and
// B (which failed) is not kept. Mutation: choosing the previous release by manifest version alone, and keeping the failed release, makes
// rollback_to "26.12.0".
func TestRollbackAfterAFailedAttemptGoesToTheReleaseThatRan(t *testing.T) {
	k := newUpKit(t)
	k.readyFails = func(link string) bool { return link == "26.12.0" }
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeRolledBack {
		t.Fatalf("the failed attempt: exit %d\n%s", code, k.out)
	}
	if k.kept("26.12.0") {
		t.Error("the release that failed its health check is still kept")
	}
	k.readyFails = nil
	c := k.archiveOf("26.13.0", "26.11.0", 179, time.Hour)
	if code := k.upgrade(UpgradeConfig{Archive: c}); code != UpgradeOK {
		t.Fatalf("the next upgrade: exit %d\n%s", code, k.out)
	}
	st := k.state0()
	if st.Rollback != "open" || st.RollbackTo != "26.11.0" {
		t.Errorf("the way back is %q to %q, want open to 26.11.0", st.Rollback, st.RollbackTo)
	}
	if !k.kept("26.11.0") {
		t.Error("the release that ran is gone")
	}
	// The command agrees with the record.
	k.out.Reset()
	if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeOK || k.link() != "26.11.0" {
		t.Fatalf("rollback: exit %d, link %s\n%s", code, k.link(), k.out)
	}
}

// C3-R3-1 (the hint alone): even when another release is kept between the two (a hand copy, a release a run stopped at), the rollback of an
// upgrade that ended well goes back to the release that run came from. Mutation: dropping the From hint of Rollback() picks 26.11.5.
func TestRollbackUsesTheRunsOwnFromWhenAnotherReleaseIsKeptBetween(t *testing.T) {
	k := newUpKit(t)
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	between := k.archiveOf("26.11.5", "26.0.0", 171, 150*time.Minute)
	if _, err := k.tk.tree.Stage(between, k.tk.root, k.tk.now, 0); err != nil {
		t.Fatal(err)
	}
	k.out.Reset()
	if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeOK || k.link() != "26.11.0" {
		t.Fatalf("exit %d, link %s\n%s", code, k.link(), k.out)
	}
}

// C3-R3-1 (prune): the real previous release is not dropped for releases that never ran. Mutation: Prune without the protected name removes
// 26.11.0 here, the oldest of four.
func TestPruneKeepsTheReleaseARollbackGoesTo(t *testing.T) {
	tk := newTreeKit(t)
	tk.stage(t, "26.11.0", 5*time.Hour, 1, 0)
	tk.stage(t, "26.11.1", 4*time.Hour, 1, 0)
	tk.stage(t, "26.11.2", 3*time.Hour, 1, 0)
	tk.stage(t, "26.12.0", 2*time.Hour, 1, 0)
	if err := tk.tree.Switch("26.12.0"); err != nil {
		t.Fatal(err)
	}
	// The oldest of four is the previous release of the one in use: it stays, and nothing else is old enough to go.
	res, err := tk.tree.pruneWithImages(3, "26.11.0")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Names) != 0 {
		t.Errorf("removed %v, want nothing", res.Names)
	}
	// Without the name it would be the one that goes.
	res, err = tk.tree.pruneWithImages(3, "")
	if err != nil || strings.Join(res.Names, ",") != "26.11.0" {
		t.Errorf("unprotected prune removed %v, %v", res.Names, err)
	}
}

// C3-R3-2: an open run whose link something else moved is closed by AbandonUpgrade, and the same file can then start a new run.
// Mutation: without AbandonUpgrade the run stays open and the second upgrade is refused with link_moved.
func TestAbandonClosesARunThatCannotGoOn(t *testing.T) {
	k := killedAt(t, "script data")
	third := k.archiveOf("26.11.5", "26.0.0", 171, 150*time.Minute)
	if _, err := k.tk.tree.Stage(third, k.tk.root, k.tk.now, 0); err != nil {
		t.Fatal(err)
	}
	if err := k.tk.tree.Switch("26.11.5"); err != nil {
		t.Fatal(err)
	}
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeRefused || !strings.Contains(k.out.String(), "--abandon") {
		t.Fatalf("exit %d, %q: the refusal does not name the way out", code, k.out)
	}
	// Nothing else ends it: a rollback is refused too.
	if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeRefused {
		t.Errorf("rollback with an open run that the link has left: exit %d", code)
	}
	k.out.Reset()
	if code := AbandonUpgrade(context.Background(), k.env); code != UpgradeOK {
		t.Fatalf("abandon: exit %d\n%s", code, k.out)
	}
	if st := k.state0(); !st.Ended || st.State != "failed" || st.Error != "abandoned" {
		t.Errorf("state %+v", st)
	}
	if r := k.lastRun(); r.State != "failed" || r.Detail["error"] != "abandoned" {
		t.Errorf("record %+v", r.Detail)
	}
	if k.link() != "26.11.5" || k.count("note release.upgraded") != 0 {
		t.Errorf("abandon changed the host or claimed a release change: link %s, %v", k.link(), k.log)
	}
	k.out.Reset()
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK || k.link() != "26.12.0" {
		t.Fatalf("the same file after the abandon: exit %d, link %s\n%s", code, k.link(), k.out)
	}
	// With no run open there is nothing to do.
	k.out.Reset()
	if code := AbandonUpgrade(context.Background(), k.env); code != UpgradeOK || !strings.Contains(k.out.String(), "nothing to abandon") {
		t.Errorf("a second abandon: exit %d, %q", code, k.out)
	}
}

// C3-R3-3: a kept release of the file's name that is above the release in use can never be a rollback target, so a rebuilt file replaces
// it; one below the release in use is a way back and stays. Mutation: refusing both makes the first Stage fail with ErrReleaseNameTaken.
func TestStageReplacesAKeptReleaseAboveTheOneInUseOnly(t *testing.T) {
	tk := newTreeKit(t)
	cur := tk.stage(t, "26.11.0", 5*time.Hour, 1, 0)
	if err := tk.tree.Switch("26.11.0"); err != nil {
		t.Fatal(err)
	}
	old := tk.stage(t, "26.12.0", 4*time.Hour, 1, cur.Manifest.Version)
	rebuilt, err := tk.tree.Stage(tk.k.releaseArchiveAt(t, tk.files("26.12.0"), installNow.Add(-time.Hour), 1), tk.root, tk.now, cur.Manifest.Version)
	if err != nil {
		t.Fatalf("a fix rebuilt under the same name is refused: %v", err)
	}
	if rebuilt.Manifest.Version <= old.Manifest.Version {
		t.Errorf("the kept copy is still the old build (%d, was %d)", rebuilt.Manifest.Version, old.Manifest.Version)
	}
	if err := tk.tree.VerifyKept(rebuilt); err != nil {
		t.Errorf("the replaced copy does not verify: %v", err)
	}
	// Now 26.12.0 is in use; a rebuilt 26.11.0 would replace a way back and is refused.
	if err := tk.tree.Switch("26.12.0"); err != nil {
		t.Fatal(err)
	}
	_, err = tk.tree.Stage(tk.k.releaseArchiveAt(t, tk.files("26.11.0"), installNow.Add(-90*time.Minute), 1), tk.root, tk.now, 0)
	if !errors.Is(err, ErrReleaseNameTaken) {
		t.Errorf("a rebuilt release below the one in use: %v, want ErrReleaseNameTaken", err)
	}
	if got, err := tk.tree.Read("26.11.0"); err != nil || got.Manifest.Version != cur.Manifest.Version {
		t.Errorf("the way back was touched: %v", err)
	}
}

// C3-R3-3 end to end: a nodes-only run leaves 26.12.0 kept; a fix rebuilt under that name then upgrades.
func TestRebuiltReleaseAfterANodesOnlyRunUpgrades(t *testing.T) {
	k := newUpKit(t)
	if code := k.upgrade(UpgradeConfig{NodesOnly: true}); code != UpgradeOK {
		t.Fatalf("nodes only: exit %d\n%s", code, k.out)
	}
	fix := k.archiveOf("26.12.0", "26.11.0", 178, time.Hour)
	if code := k.upgrade(UpgradeConfig{Archive: fix}); code != UpgradeOK || k.link() != "26.12.0" {
		t.Fatalf("the rebuilt release: exit %d, link %s\n%s", code, k.link(), k.out)
	}
}

// C3-R3-5: the same file again is "in use already" only when the link names that release. After a hand switch back the state file still
// says ok; the operator who repeats the upgrade gets it. Mutation: dropping the link test prints "in use already" and exits 0 at 26.11.0.
func TestSameFileAfterTheLinkWentBackRunsAgain(t *testing.T) {
	k := newUpKit(t)
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	if err := k.tk.tree.Switch("26.11.0"); err != nil {
		t.Fatal(err)
	}
	k.out.Reset()
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK || k.link() != "26.12.0" || strings.Contains(k.out.String(), "in use already") {
		t.Fatalf("exit %d, link %s\n%s", code, k.link(), k.out)
	}
	// The same file with the link where it belongs is still nothing to do.
	k.out.Reset()
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK || !strings.Contains(k.out.String(), "in use already") {
		t.Errorf("repeat: exit %d\n%s", code, k.out)
	}
}

// C3-SEC-R3-1: the migrate verb fails after the repair began and Postgres cannot be read: the floor is unknown and may be above the code of
// the old release, so the link stays on the new one and nothing of the old stack is started (exit 1). Mutation: the fallback keyed on
// Migrated alone rolls back to a release whose migrate would refuse the schema.
func TestFailedMigrateWithAnUnreadableFloorDoesNotRollBackBlind(t *testing.T) {
	k := newUpKit(t)
	k.failScript = map[string]error{"migrate@26.12.0": errors.New("verb failed")}
	k.psqlErr = errors.New("psql: connection refused")
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeFailed {
		t.Fatalf("exit %d\n%s\n%s", code, k.out, strings.Join(k.log, "\n"))
	}
	if k.link() != "26.12.0" || k.count("script stop-apps 26.11.0") != 0 {
		t.Errorf("link %s:\n%s", k.link(), strings.Join(k.log, "\n"))
	}
	if st := k.state0(); !st.MigrateStarted || st.Migrated {
		t.Errorf("state %+v", st)
	}
	// The same failure before the repair (the data services did not come up) still rolls back: no database change is possible there.
	d := newUpKit(t)
	d.failScript = map[string]error{"data@26.12.0": errors.New("verb failed")}
	d.psqlErr = errors.New("psql: connection refused")
	if code := d.upgrade(UpgradeConfig{}); code != UpgradeRolledBack || d.link() != "26.11.0" {
		t.Errorf("a failed data verb: exit %d, link %s", code, d.link())
	}
}

// C3-SEC-R3-2: a failure of the link in step 4 puts the link and versions.json back and leaves the stack alone: no data service is stopped
// or recreated, and the run ends 7 with the old release asked whether it still answers. Mutation: the full rollback runs stop-apps and data
// of 26.11.0.
func TestFailedLinkMoveDoesNotRestartAHealthyStack(t *testing.T) {
	k := newUpKit(t)
	set := k.env.Tree.SetLink
	if set == nil {
		set = setLink
	}
	k.env.Tree.SetLink = func(link, target string) error {
		if strings.HasSuffix(filepath.ToSlash(target), "/26.12.0") {
			return errors.New("the link cannot be moved")
		}
		return set(link, target)
	}
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeRolledBack {
		t.Fatalf("exit %d\n%s\n%s", code, k.out, strings.Join(k.log, "\n"))
	}
	for _, l := range k.log {
		if strings.HasPrefix(l, "script stop-apps") || strings.HasPrefix(l, "script data") || strings.HasPrefix(l, "script migrate") || strings.HasPrefix(l, "script apps") {
			t.Errorf("a stack verb ran: %q", l)
		}
	}
	if k.count("script ready 26.11.0") != 1 || k.link() != "26.11.0" || k.versions().Panel != "26.11.0" {
		t.Errorf("link %s versions %+v:\n%s", k.link(), k.versions(), strings.Join(k.log, "\n"))
	}
	st := k.state0()
	if !st.Ended || !st.RolledBack || !st.NoteWritten(EventReleaseRolledBack) {
		t.Errorf("state %+v", st)
	}
}

// C3-SEC-R3-2 (preflight): a trust directory that cannot be written is refused before anything moves. Mutation: dropping the probe lets the
// run start and fail in step 4.
func TestPreflightRefusesAnUnwritableTrustDirectory(t *testing.T) {
	k := newUpKit(t)
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	k.env.Tree.Trust = filepath.Join(blocker, "trust")
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeRefused || !strings.Contains(k.out.String(), "trust_not_writable") {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	if k.link() != "26.11.0" || k.state0() != nil || k.count("backup") != 0 {
		t.Errorf("something ran: %v", k.log)
	}
}

// C3-SEC-R3-3: the highest min_version put in use is kept in versions.json and binds a later rollback and restore, not only the one of the
// release in use. Mutation: judging against cur.Manifest alone returns "open" for the second row.
func TestMinVersionHighWaterMarkBindsLaterRollbacks(t *testing.T) {
	k := newUpKitMin(t, 5)
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	if v := k.versions(); v.MinVersion != 5 {
		t.Fatalf("versions.json holds min_version %d, want 5", v.MinVersion)
	}
	cur, err := k.tk.tree.Read("26.12.0")
	if err != nil {
		t.Fatal(err)
	}
	prev, err := k.tk.tree.Read("26.11.0")
	if err != nil {
		t.Fatal(err)
	}
	// The release in use signs a floor below prev (min_version 5 against a version in the billions): open.
	if w, err := k.env.judgeWay(context.Background(), cur, prev, false); err != nil || w != "open" {
		t.Fatalf("judgeWay = %q, %v", w, err)
	}
	// An earlier release had signed a higher floor: the mark keeps it.
	if err := trust.UpdateVersions(k.tk.tree.Trust, func(v *trust.Versions) { v.MinVersion = prev.Manifest.Version + 1 }); err != nil {
		t.Fatal(err)
	}
	if w, err := k.env.judgeWay(context.Background(), cur, prev, false); err != nil || w != "below_min_version" {
		t.Errorf("with the mark above prev: %q, %v", w, err)
	}
	// And the restore's switch refuses it with nothing changed.
	err = SwitchReleaseForRestore(context.Background(), RestoreSwitch{Tree: k.env.Tree, Release: "26.11.0", BaseRelease: "26.11.0", Compose: &imageComposer{}, Out: &strings.Builder{}})
	if !errors.Is(err, manifest.ErrBelowMinVersion) || k.link() != "26.12.0" {
		t.Errorf("restore switch: %v, link %s", err, k.link())
	}
}

// C3-SEC-R3-4: the new hub's key must be the one the nodes were pinned to, read from the running hub before step 5, and not only the file the
// new hub wrote itself. Mutation: dropping the comparison in stepHealth ends the run ok with a changed key.
func TestChangedHubKeyFailsTheEndTestAndRollsBack(t *testing.T) {
	for _, changed := range []bool{false, true} {
		k := newUpKit(t)
		k.env.HubPin = func(_ context.Context, dir string) ([]byte, error) {
			if changed && filepath.Base(dir) == "26.12.0" {
				return []byte("q"), nil
			}
			return []byte("p"), nil
		}
		// The leaf of the running hub is whatever the file of the release in use says.
		k.env.Health.HubSPKI = func(context.Context) ([]byte, error) {
			if changed && k.link() == "26.12.0" {
				return []byte("q"), nil
			}
			return []byte("p"), nil
		}
		code := k.upgrade(UpgradeConfig{})
		switch {
		case !changed && code != UpgradeOK:
			t.Errorf("an unchanged key: exit %d\n%s", code, k.out)
		case changed && (code != UpgradeRolledBack || k.link() != "26.11.0"):
			t.Errorf("a changed key: exit %d, link %s\n%s", code, k.link(), k.out)
		}
	}
}

// C3-SEC-R3-5: with the root of trust in the tree, a kept release whose manifest.json has a bad signature is no target, even when its files
// match that manifest. Without a root the check is left out (a caller that has none). Mutation: dropping verifySigned passes the second row.
func TestVerifyKeptChecksTheSignatureWhenItHasARoot(t *testing.T) {
	tk := newTreeKit(t)
	k := tk.stage(t, "26.11.0", 3*time.Hour, 1, 0)
	signed := tk.tree
	signed.Root = tk.root
	if err := signed.VerifyKept(k); err != nil {
		t.Fatalf("an intact release with the root: %v", err)
	}
	file := filepath.Join(k.Dir, manifest.ArchiveManifestName)
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	signedEnv := &signv1.Envelope{}
	if err := protojson.Unmarshal(b, signedEnv); err != nil {
		t.Fatal(err)
	}
	signedEnv.Signatures[0].Sig[0] ^= 0xff
	nb, err := protojson.Marshal(signedEnv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, nb, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := signed.VerifyKept(k); !errors.Is(err, ErrReleaseNotKept) {
		t.Errorf("a bad signature with the root: %v", err)
	}
	if err := tk.tree.VerifyKept(k); err != nil {
		t.Errorf("without a root only the hashes are judged: %v", err)
	}
}
