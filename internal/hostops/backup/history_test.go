package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

const (
	history5     = "00000005.history"
	historyText5 = "1\t0/5000000\tno recovery target specified\n"
)

// BACKUPFIX-C2-1: the history file of a restore's new timeline goes into the repository from the restore itself, whatever `.on` says (a new
// server has none, and archive.sh drops what it is given without it). The object opens to the file, the chain verifies, a repeat adds
// nothing, and the copy that archive_command may queue later on a server with `.on` is a duplicate.
//
// Mutations: an append on every call (two lines for one object and verify fails), a line without the plain hash (the queued copy is a
// conflict and the drain of the next restore refuses), ArchiveHistory that waits for `.on`.
func TestArchiveHistoryKeepsTheFileWithoutOn(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if _, err := r.env.WALRun(ctx); err != nil { // the first line of the chain
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(r.env.Paths.WALArchive, ".on")); err != nil {
		t.Fatal(err)
	}
	r.env.SkipIfBusy = true // a restore waits for the lock whatever the Env says
	for i := 0; i < 2; i++ {
		if err := r.env.ArchiveHistory(ctx, history5, []byte(historyText5)); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	ls := r.lineKinds(catalog.KindWAL)
	if len(ls) != 1 || ls[0].Name != history5+".zst.age" || ls[0].Timeline != 5 || ls[0].SysID != testSys {
		t.Fatalf("lines: %+v", ls)
	}
	if got := string(r.open(HistoryObject(5))); got != historyText5 {
		t.Fatalf("the object holds %q", got)
	}
	if v := r.verify(); !v.OK() {
		t.Fatalf("verify: %v", v.Problems)
	}
	r.queue(history5, historyText5)
	rep, err := r.env.WALRun(ctx)
	if err != nil || rep.Duplicates != 1 || len(rep.Conflicts) != 0 || len(r.lineKinds(catalog.KindWAL)) != 1 {
		t.Fatalf("the queued copy: %+v %v", rep, err)
	}
}

// Another history under a name that has a line is never written over its object, and a server with no recipient keeps nothing: both are
// restore.ErrHistoryNotKept, which the restore reports and does not stop at.
//
// Mutation: the object written again for other content (its line then signs bytes that are gone), or a nil error for a file that was not
// kept.
func TestArchiveHistoryThatCannotBeKeptSaysSo(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if _, err := r.env.WALRun(ctx); err != nil {
		t.Fatal(err)
	}
	if err := r.env.ArchiveHistory(ctx, history5, []byte(historyText5)); err != nil {
		t.Fatal(err)
	}
	if err := r.env.ArchiveHistory(ctx, history5, []byte("1\t0/9000000\tanother\n")); !errors.Is(err, restore.ErrHistoryNotKept) {
		t.Fatalf("other content: %v", err)
	}
	if got := string(r.open(HistoryObject(5))); got != historyText5 {
		t.Fatalf("the object was written over: %q", got)
	}
	if err := os.Remove(r.env.Paths.recipients()); err != nil {
		t.Fatal(err)
	}
	if err := r.env.ArchiveHistory(ctx, "00000006.history", []byte(historyText5)); !errors.Is(err, restore.ErrHistoryNotKept) {
		t.Fatalf("no recipient: %v", err)
	}
	if err := r.env.ArchiveHistory(ctx, "../00000006.history", nil); err == nil || errors.Is(err, restore.ErrHistoryNotKept) {
		t.Fatalf("a name that is not a history file's: %v", err)
	}
}

// A kill between the object and its line leaves one object with no line. The resumed restore forgives that one object, and no other, and the
// repeat of step 7 replaces it.
//
// Mutation: Forgive dropping every "no line" problem.
func TestAResumeForgivesOnlyTheStrayHistoryObject(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if _, err := r.env.WALRun(ctx); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{HistoryObject(5), "wal/00000001/" + seg3 + ".zst.age"} {
		p := filepath.Join(r.env.Paths.Repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("half an object"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	v := r.verify()
	if len(v.Problems) != 2 {
		t.Fatalf("problems: %v", v.Problems)
	}
	v.Forgive(HistoryObject(5))
	if len(v.Problems) != 1 || v.OK() {
		t.Fatalf("after Forgive: %v", v.Problems)
	}
	if err := os.Remove(filepath.Join(r.env.Paths.Repo, "wal", "00000001", seg3+".zst.age")); err != nil {
		t.Fatal(err)
	}
	if err := r.env.ArchiveHistory(ctx, history5, []byte(historyText5)); err != nil {
		t.Fatal(err)
	}
	if v := r.verify(); !v.OK() {
		t.Fatalf("after the repeat: %v", v.Problems)
	}
}
