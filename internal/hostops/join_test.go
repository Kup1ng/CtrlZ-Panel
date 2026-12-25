package hostops

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// Tests of the join of the restore (C1R) with the upgrade (C3): each names the finding it holds and the mutation that makes it fail.

// J1 and JOIN-SEC-1: an upgrade that died before its link moved leaves 26.12.0 staged and the run open. `restore full --release 26.12.0` closes that run
// at step 4 and then switches to the same release. The abandon that the restore calls must leave the release it is about to switch to, or the switch
// refuses a release that is not kept, with the data already moved aside. Real AbandonUpgradeKeeping, real tree.
// Mutation: dropping `st.To != keep` from the Unstage condition removes releases/26.12.0, and the switch fails with ErrReleaseNotKept.
func TestRestoreSwitchToTheStagedReleaseOfAnOpenUpgrade(t *testing.T) {
	setup := func(t *testing.T) *upKit {
		k := killedAt(t, "gen-secrets")
		if k.link() != "26.11.0" {
			t.Fatalf("the upgrade moved the link to %s before the kill", k.link())
		}
		if st := k.state0(); st.Ended || st.To != "26.12.0" {
			t.Fatalf("the open run is %+v", st)
		}
		return k
	}
	sw := func(k *upKit) RestoreSwitch {
		return RestoreSwitch{Tree: k.tk.tree, Release: "26.12.0", BaseRelease: "26.9.0", Compose: &imageComposer{}, Out: k.out}
	}
	t.Run("keep", func(t *testing.T) {
		k := setup(t)
		if err := CheckRestoreSwitch(sw(k)); err != nil {
			t.Fatalf("step 1: %v", err)
		}
		if code := AbandonUpgradeKeeping(context.Background(), k.env, "26.12.0"); code != UpgradeOK {
			t.Fatalf("abandon: exit %d\n%s", code, k.out)
		}
		if st := k.state0(); !st.Ended || st.Error != "abandoned" {
			t.Errorf("the run is not closed: %+v", st)
		}
		if err := SwitchReleaseForRestore(context.Background(), sw(k)); err != nil {
			t.Fatalf("the switch after the abandon: %v", err)
		}
		if k.link() != "26.12.0" {
			t.Errorf("the link is %s", k.link())
		}
	})
	// Without a name to keep, the abandon still takes an unfinished staged release out (the ordinary `ctrlz upgrade --abandon`).
	t.Run("plain abandon still unstages", func(t *testing.T) {
		k := setup(t)
		if code := AbandonUpgrade(context.Background(), k.env); code != UpgradeOK {
			t.Fatalf("abandon: exit %d", code)
		}
		if err := SwitchReleaseForRestore(context.Background(), sw(k)); !errors.Is(err, ErrReleaseNotKept) {
			t.Errorf("the switch after a plain abandon: %v, want ErrReleaseNotKept", err)
		}
	})
}

// J2 and JOIN-SEC-2: a restore that moves no release (no --release, or the link on N already) writes no switch row, and the restored ops_runs holds the
// rows of the time it was restored to. RecordRestoreInUse writes the row of the release the link names, under an id of the restore's run id, so a resume
// sends the same row; RecordsSwitch says which of the two cases a restore is in, so step 10 writes one row and never two.
// Mutation: no row (the function returns early) leaves the class row on the older release; an id that is random on every call fails the resume check.
func TestRestoreRecordsTheReleaseInUse(t *testing.T) {
	tk := newTreeKit(t)
	older := tk.stage(t, "26.11.0", 3*time.Hour, 1, 0)
	newer := tk.stage(t, "26.12.0", 2*time.Hour, 1, older.Manifest.Version)
	if err := tk.tree.Switch("26.12.0"); err != nil {
		t.Fatal(err)
	}
	if err := trust.UpdateVersions(tk.tree.Trust, func(v *trust.Versions) { v.Panel = "26.12.0"; v.Node = 9 }); err != nil {
		t.Fatal(err)
	}
	rec := &fakeRec{}
	in := RestoreSwitch{Tree: tk.tree, Release: "26.12.0", BaseRelease: "26.9.0", Rec: rec, RunID: "restore-run-1", Now: func() time.Time { return installNow }}
	// The link is on N and versions.json names N: the switch would write no row, so the in-use row is the only one.
	if w, err := in.RecordsSwitch(); err != nil || w {
		t.Fatalf("RecordsSwitch with the link on N: %v, %v", w, err)
	}
	// A different N would move the link, and the switch writes its own row.
	other := in
	other.Release = "26.11.0"
	if w, err := other.RecordsSwitch(); err != nil || !w {
		t.Fatalf("RecordsSwitch with a link that moves: %v, %v", w, err)
	}
	in.Release = ""
	for i := 0; i < 2; i++ { // the second call is the resume
		if err := RecordRestoreInUse(context.Background(), in); err != nil {
			t.Fatal(err)
		}
	}
	if len(rec.runs) != 2 || rec.runs[0].ID != rec.runs[1].ID {
		t.Fatalf("rows %+v: want the same id twice", rec.runs)
	}
	r := rec.runs[0]
	if r.Kind != opsrec.KindUpgrade || r.State != opsrec.StateOK || r.Version != "26.12.0" || r.Detail["class"] != "panel" ||
		fmt.Sprint(r.Detail["manifest_version"]) != fmt.Sprint(newer.Manifest.Version) || r.Detail["rollback"] != nil {
		t.Errorf("row %+v: want an ok upgrade row of 26.12.0 with its manifest version and no judgement", r)
	}
	// JR2-SEC-1: the page treats a kind-upgrade row with no host step as a run that moved nothing and shows an older run's way back. The row of a
	// restore must say the release was put in use (step_host ok), so that adminapi's leavesWayBackAlone leaves it alone.
	// Mutation: building the detail with no Steps leaves step_host out.
	if r.Detail["step_host"] != opsrec.StepOK {
		t.Errorf("row %+v: the in-use row has no step_host ok, so the page would borrow an older run's way back", r)
	}
	// No run id, no row: a resume could not send the same one.
	in.RunID = ""
	if err := RecordRestoreInUse(context.Background(), in); !errors.Is(err, ErrRestoreSwitchNoRunID) {
		t.Errorf("no run id: %v", err)
	}
}

// JR2-SEC-2: the tags a rehearsal's stage loads into Docker are the ones no kept release names; a tag a kept release names is never offered for removal, since
// a rollback may need it and the rehearsal found it held already.
// Mutation: returning every tag of the staged archives would take ctrlz/panel:test, the tag of the release in use, out of Docker.
func TestUnkeptImageTagsLeavesTheTagsOfKeptReleases(t *testing.T) {
	tk := newTreeKit(t)
	tk.stage(t, "26.11.0", 3*time.Hour, 1, 0)
	if err := tk.tree.Switch("26.11.0"); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(t.TempDir(), "staged")
	if err := os.MkdirAll(filepath.Join(staged, "images"), 0o755); err != nil {
		t.Fatal(err)
	}
	// One archive holds a new tag and the held one; the second repeats the new tag.
	both := imageTar(t, "ctrlz/panel:27.1.0", "bbbb2222")
	held := imageTar(t, "ctrlz/panel:test", imageID)
	for name, b := range map[string]string{"a.tar": both, "b.tar": held, "c.tar": both} {
		if err := os.WriteFile(filepath.Join(staged, "images", name), []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := UnkeptImageTags(staged, tk.tree)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "ctrlz/panel:27.1.0" {
		t.Errorf("tags to remove %v, want only ctrlz/panel:27.1.0", got)
	}
	// A machine with no releases kept (the bare machine) holds nothing back.
	got, err = UnkeptImageTags(staged, ReleaseTree{Opt: filepath.Join(t.TempDir(), "none")})
	if err != nil || len(got) != 2 {
		t.Errorf("a tree with nothing kept: %v, %v", got, err)
	}
}

// JR2-5: RecordsSwitch needs only the link and versions.json, so it does not hash the release again while every service is stopped; the checks of steps 1 and 4
// and the switch still do. A release with a changed file is refused by the check and not by RecordsSwitch.
// Mutation: letting RecordsSwitch verify the release makes the second call fail with ErrReleaseNotKept.
func TestRecordsSwitchDoesNotHashTheRelease(t *testing.T) {
	tk := newTreeKit(t)
	tk.stage(t, "26.11.0", 3*time.Hour, 1, 0)
	newer := tk.stage(t, "26.12.0", 2*time.Hour, 1, 0)
	if err := tk.tree.Switch("26.11.0"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(newer.Dir, "debs", "placeholder"), []byte("changed"), 0o644); err != nil {
		t.Fatal(err)
	}
	in := RestoreSwitch{Tree: tk.tree, Release: "26.12.0", BaseRelease: "26.9.0"}
	if err := CheckRestoreSwitch(in); !errors.Is(err, ErrReleaseNotKept) {
		t.Fatalf("the check of a release with a changed file: %v", err)
	}
	if w, err := in.RecordsSwitch(); err != nil || !w {
		t.Errorf("RecordsSwitch: %v, %v", w, err)
	}
}

// JNS1-2: the tags a kept release names are read strictly when images are removed. A kept release with an archive that does not parse names no tag that can be
// read, so offering ctrlz/panel:27.1.0 for removal would take a tag from under a running container; the answer is an error and the caller removes nothing.
// Mutation: reading the tags with imageTags (an archive that does not read names none) returns the tag as free.
func TestDropKeptImageTagsRefusesWhenAKeptReleaseCannotBeRead(t *testing.T) {
	opt := t.TempDir()
	live := ReleaseTree{Opt: opt}
	imgs := filepath.Join(opt, "releases", "27.1.0", "images")
	if err := os.MkdirAll(imgs, 0o755); err != nil {
		t.Fatal(err)
	}
	tags := []string{"ctrlz/panel:27.1.0", "ctrlz/stray:27.1.0"}
	if err := os.WriteFile(filepath.Join(imgs, "a.tar"), []byte(imageTar(t, "ctrlz/panel:27.1.0", "bbbb2222")), 0o644); err != nil {
		t.Fatal(err)
	}
	left, err := DropKeptImageTags(tags, live)
	if err != nil || len(left) != 1 || left[0] != "ctrlz/stray:27.1.0" {
		t.Fatalf("readable kept release: %v, %v", left, err)
	}
	if err := os.WriteFile(filepath.Join(imgs, "b.tar"), []byte("not a docker archive"), 0o644); err != nil {
		t.Fatal(err)
	}
	if left, err := DropKeptImageTags(tags, live); err == nil || left != nil {
		t.Fatalf("a kept release with a damaged archive: %v, %v; want an error and nothing to remove", left, err)
	}
	// A release with no images directory names no tag and is no obstacle.
	if err := os.RemoveAll(filepath.Join(opt, "releases", "27.1.0")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(opt, "releases", "27.0.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	if left, err := DropKeptImageTags(tags, live); err != nil || len(left) != 2 {
		t.Fatalf("a release with no archives: %v, %v", left, err)
	}
}
