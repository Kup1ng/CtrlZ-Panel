package restore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// finishedWith writes a finished restore.json whose old data volume exists beside the host's data directory.
func finishedWith(t *testing.T, r *runRig, stopped time.Time) string {
	t.Helper()
	old := r.host.data + ".pre-restore-20261201T120000Z"
	if err := os.MkdirAll(filepath.Join(old, "base"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, "base", "f"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	st := State{StartedAt: stamp(stopped), StoppedAt: stamp(stopped), FinishedAt: stamp(stopped.Add(time.Hour)), Step: 10, PreRestore: old}
	if err := Save(Path(r.cfg.Ops), st); err != nil {
		t.Fatal(err)
	}
	return old
}

// `restore cleanup` removes the old data volume at once, the nightly run only after seven days, and an open restore is left alone.
func TestCleanupOldVolume(t *testing.T) {
	ctx := context.Background()
	r := newRunRig(t)
	old := finishedWith(t, r, r.now)

	rep, err := r.cfg.CleanupOldVolumes(ctx, false)
	if err != nil || len(rep.Removed) != 0 || len(rep.Kept) != 1 || !rep.Kept[0].EndsAt.Equal(r.now.Add(OldVolumeKeep)) {
		t.Fatalf("the nightly run on day 0: %+v %v", rep, err)
	}
	r.now = r.now.Add(OldVolumeKeep - time.Minute)
	if rep, err = r.cfg.CleanupOldVolumes(ctx, false); err != nil || len(rep.Removed) != 0 {
		t.Fatalf("the nightly run one minute early removed it: %+v %v", rep, err)
	}
	r.now = r.now.Add(2 * time.Minute)
	if rep, err = r.cfg.CleanupOldVolumes(ctx, false); err != nil || len(rep.Removed) != 1 {
		t.Fatalf("the nightly run on day 7: %+v %v", rep, err)
	}
	if _, err := os.Lstat(old); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the old volume is still there: %v", err)
	}
	if st, _ := Load(Path(r.cfg.Ops)); st.PreRestoreRemovedAt == "" {
		t.Fatal("the record does not say the volume was removed")
	}
	// A second run finds nothing to do.
	if rep, err = r.cfg.CleanupOldVolumes(ctx, true); err != nil || len(rep.Removed) != 0 {
		t.Fatalf("a second cleanup: %+v %v", rep, err)
	}

	// The command does not wait.
	r2 := newRunRig(t)
	old2 := finishedWith(t, r2, r2.now)
	if rep, err = r2.cfg.CleanupOldVolumes(ctx, true); err != nil || len(rep.Removed) != 1 {
		t.Fatalf("restore cleanup: %+v %v", rep, err)
	}
	if _, err := os.Lstat(old2); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("restore cleanup left the volume")
	}
}

// An open restore keeps its old volume: the old data is the way back until the restore is finished.
func TestCleanupRefusesWhileARestoreIsOpen(t *testing.T) {
	r := newRunRig(t)
	old := finishedWith(t, r, r.now)
	st, _ := Load(Path(r.cfg.Ops))
	st.FinishedAt = ""
	if err := Save(Path(r.cfg.Ops), st); err != nil {
		t.Fatal(err)
	}
	for _, now := range []bool{true, false} {
		if _, err := r.cfg.CleanupOldVolumes(context.Background(), now); !errors.Is(err, ErrRestoreOpen) {
			t.Fatalf("now=%v: %v", now, err)
		}
	}
	if _, err := os.Lstat(old); err != nil {
		t.Fatalf("an open restore lost its old volume: %v", err)
	}
}

// The name comes from a file, and goes to RemoveAll as root: a name that is not beside the data directory under the prefix this tool makes
// is refused, and so is a file or a link under the right name.
func TestCleanupRefusesAForeignName(t *testing.T) {
	r := newRunRig(t)
	victim := filepath.Join(t.TempDir(), "keep")
	if err := os.MkdirAll(victim, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{victim, r.host.data + ".other", r.host.data, filepath.Dir(r.host.data), r.host.data + ".pre-restore-x/../" + filepath.Base(r.host.data)} {
		st := State{StartedAt: stamp(r.now), StoppedAt: stamp(r.now), FinishedAt: stamp(r.now), Step: 10, PreRestore: name}
		if err := Save(Path(r.cfg.Ops), st); err != nil {
			t.Fatal(err)
		}
		if _, err := r.cfg.CleanupOldVolumes(context.Background(), true); err == nil {
			t.Errorf("the name %q was accepted", name)
		}
	}
	if _, err := os.Lstat(victim); err != nil {
		t.Fatalf("a foreign directory was removed: %v", err)
	}
	// A plain file under the right name is not the data directory.
	f := r.host.data + ".pre-restore-file"
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	st := State{StartedAt: stamp(r.now), StoppedAt: stamp(r.now), FinishedAt: stamp(r.now), Step: 10, PreRestore: f}
	if err := Save(Path(r.cfg.Ops), st); err != nil {
		t.Fatal(err)
	}
	if _, err := r.cfg.CleanupOldVolumes(context.Background(), true); err == nil {
		t.Fatal("a file was removed as a data volume")
	}
}

// A second restore keeps the first one's record, so the volume of the first is still found and removed, and one old volume does not
// make the other's go early or stay.
func TestCleanupFindsTheVolumeOfAnEarlierRestore(t *testing.T) {
	ctx := context.Background()
	r := newRunRig(t)
	first := finishedWith(t, r, r.now)
	prev, _ := Load(Path(r.cfg.Ops))
	if err := archiveFinished(r.cfg.Ops, prev); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(Path(r.cfg.Ops)); !errors.Is(err, ErrNoRestore) {
		t.Fatalf("the finished record is still restore.json: %v", err)
	}
	// An archived record of the same second does not overwrite.
	if err := Save(Path(r.cfg.Ops), prev); err != nil {
		t.Fatal(err)
	}
	if err := archiveFinished(r.cfg.Ops, prev); err != nil {
		t.Fatal(err)
	}
	if m, _ := filepath.Glob(filepath.Join(r.cfg.Ops, archivedGlob)); len(m) != 2 {
		t.Fatalf("archived records: %v", m)
	}
	rep, err := r.cfg.CleanupOldVolumes(ctx, true)
	if err != nil || len(rep.Removed) != 1 || rep.Removed[0] != first {
		t.Fatalf("%+v %v", rep, err)
	}
	// A restore that is not finished cannot be archived.
	open := prev
	open.FinishedAt = ""
	if err := archiveFinished(r.cfg.Ops, open); err == nil {
		t.Fatal("an open restore was archived")
	}
}

// A restore that starts over a finished one is allowed, and the finished one's record is kept; one that starts over an open one is refused
// and moves nothing.
func TestStartOverAFinishedRestoreKeepsItsRecord(t *testing.T) {
	ctx := context.Background()
	r := newRunRig(t)
	finishedWith(t, r, r.now.Add(-48*time.Hour))
	if _, err := r.cfg.Start(ctx, r.in, []string{"no-replay"}); err != nil {
		t.Fatalf("a second restore over a finished one: %v", err)
	}
	if m, _ := filepath.Glob(filepath.Join(r.cfg.Ops, archivedGlob)); len(m) != 1 {
		t.Fatalf("the finished record was not kept: %v", m)
	}
	if st, _ := Load(Path(r.cfg.Ops)); st.FinishedAt != "" {
		t.Fatalf("restore.json is not the new one: %+v", st)
	}
	if _, err := r.cfg.Start(ctx, r.in, nil); err == nil {
		t.Fatal("a restore started over an open one")
	}
	if m, _ := filepath.Glob(filepath.Join(r.cfg.Ops, archivedGlob)); len(m) != 1 {
		t.Fatalf("a refused start moved a record: %v", m)
	}
}

// A killed run's plain dumps are removed after a day, by name and as regular files only; a young one (a run in progress is excluded by the
// lock, and by its age as well) and a file of another name stay.
func TestSweepStageFiles(t *testing.T) {
	ops, ch := t.TempDir(), t.TempDir()
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	mk := func(dir, name string, age time.Duration) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("rows"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, now.Add(-age), now.Add(-age)); err != nil {
			t.Fatal(err)
		}
		return p
	}
	oldStage := mk(ops, "tenant-stage-aa.sql", 25*time.Hour)
	young := mk(ops, "tenant-stage-bb.sql", time.Hour)
	other := mk(ops, "tenant-restore.json", 90*time.Hour)
	oldZip := mk(ch, "restore-x.zip", 48*time.Hour)
	keepZip := mk(ch, "backup-x.zip", 48*time.Hour)
	n, err := SweepStageFiles(ops, ch, now, StageMaxAge)
	if err != nil || n != 2 {
		t.Fatalf("%d %v", n, err)
	}
	for _, p := range []string{oldStage, oldZip} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s stays", filepath.Base(p))
		}
	}
	for _, p := range []string{young, other, keepZip} {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("%s was removed", filepath.Base(p))
		}
	}
}

// The start of a run that holds the lock removes a stage file of any age, and the plain tar of a killed extraction beside the data
// directory (13.2 X6); a symlink or a directory under those names is not removed as a file.
func TestStartSweepsEveryPlainCopy(t *testing.T) {
	ops := t.TempDir()
	now := time.Now()
	young := filepath.Join(ops, "tenant-stage-cc.sql")
	if err := os.WriteFile(young, []byte("rows"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := SweepStageFiles(ops, "", now, 0); err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	if _, err := os.Lstat(young); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a young stage file stays after the start of a run")
	}
	parent := t.TempDir()
	data := filepath.Join(parent, "data")
	tar := filepath.Join(parent, ".base-123.tar")
	if err := os.WriteFile(tar, []byte("db"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(parent, ".base-dir.tar")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if n, err := SweepBaseTars(data); err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	if _, err := os.Lstat(tar); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the tar stays")
	}
	if _, err := os.Lstat(dir); err != nil {
		t.Fatal("a directory was removed as a tar")
	}
}
