package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// Tests of review round 3 of package B6 (P7B6-r3-*).

// P7B6-r3-1: three or more changes of the recipient file inside one outage of the admin container give one row each, middle sets included.
func TestEveryMiddleRecipientSetIsNotedAfterALongOutage(t *testing.T) {
	r := newRig(t)
	failing := true
	var notes []recipNote
	r.env.Note = func(_ context.Context, ev string, p map[string]string) error {
		if ev != "backup.recipients" {
			return nil
		}
		if failing {
			return errors.New("admin is down")
		}
		notes = append(notes, recipNote{p["old"], p["new"]})
		return nil
	}
	ctx := testCtx()
	if _, err := r.env.WALRun(ctx); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := os.WriteFile(r.env.Paths.RecipientsFile(), newRig(t).recips, 0o640); err != nil {
			t.Fatal(err)
		}
		r.now = r.now.Add(time.Minute)
		if _, err := r.env.WALRun(ctx); err != nil {
			t.Fatal(err)
		}
	}
	failing = false
	r.now = r.now.Add(time.Minute)
	if _, err := r.env.WALRun(ctx); err != nil {
		t.Fatal(err)
	}
	if len(notes) != 3 {
		t.Fatalf("%d notes, want one for each of the three changes: %+v", len(notes), notes)
	}
	for i := 1; i < len(notes); i++ {
		if notes[i].old != notes[i-1].new {
			t.Fatalf("the notes do not chain at %d: %+v", i, notes)
		}
	}
	r.now = r.now.Add(time.Minute)
	if _, err := r.env.WALRun(ctx); err != nil || len(notes) != 3 {
		t.Fatalf("a note twice: %d %v", len(notes), err)
	}
}

// P7B6-r3-2: a rotation that died after its key line and lost sign.key.next must stop the writers: a line signed by the retired key would
// not verify, and the run would report success.
func TestAKeyLineWhoseFileIsGoneStopsEveryWriter(t *testing.T) {
	for name, damage := range map[string]func(path string) error{
		"missing":   os.Remove,
		"truncated": func(p string) error { return os.WriteFile(p, []byte("torn"), 0o600) },
	} {
		r := secretsRig(t)
		if _, err := r.env.SecretsRun(testCtx(), false); err != nil {
			t.Fatal(err)
		}
		next, err := catalog.GenerateKey(randReader{})
		if err != nil {
			t.Fatal(err)
		}
		if err := writeNew(r.env.Paths.signKeyNext(), next.Text(), 0o600); err != nil {
			t.Fatal(err)
		}
		w, err := r.env.writer()
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Update(testCtx(), func(tx *catalog.Tx) error {
			last, _, _ := tx.Last()
			_, aerr := tx.Append(catalog.Line{Kind: catalog.KindKey, NewKey: next.PublicBase64(), SysID: last.SysID})
			return aerr
		}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := damage(r.env.Paths.signKeyNext()); err != nil {
			t.Fatal(err)
		}
		before := len(r.lines())
		w, err = r.env.writer()
		if err != nil {
			t.Fatal(err)
		}
		err = w.Update(testCtx(), func(tx *catalog.Tx) error {
			last, _, _ := tx.Last()
			_, aerr := tx.Append(catalog.Line{Kind: catalog.KindGap, Reason: "test", SysID: last.SysID})
			return aerr
		})
		if err == nil || !strings.Contains(err.Error(), next.PublicBase64()) {
			t.Fatalf("%s: a writer signed with the retired key or the error does not name the key: %v", name, err)
		}
		if len(r.lines()) != before {
			t.Fatalf("%s: a line was written", name)
		}
		if _, err := r.env.RotateSign(testCtx()); err == nil {
			t.Fatalf("%s: rotate went on over a key line it cannot sign after", name)
		}
	}
}

// P7B6-r4-1: the key line reached the catalog but its fsync failed, so RotateSign got an error. sign.key.next is then the only copy of the
// key the line names; deleting it would stop every writer for good. The next writer must finish the rotation instead.
func TestAKeyLineWhoseSyncFailedIsFinishedByTheNextWriter(t *testing.T) {
	r := secretsRig(t)
	if _, err := r.env.SecretsRun(testCtx(), false); err != nil {
		t.Fatal(err)
	}
	fail := true
	r.env.syncFile = func(f *os.File) error {
		if err := f.Sync(); err != nil {
			return err
		}
		if fail {
			fail = false
			return errors.New("test: fsync failed after the write")
		}
		return nil
	}
	if _, err := r.env.RotateSign(testCtx()); err == nil {
		t.Fatal("rotate reported success over a failed sync")
	}
	if _, err := os.Stat(r.env.Paths.signKeyNext()); err != nil {
		t.Fatalf("sign.key.next was removed although its line may be on the disk: %v", err)
	}
	var keyLines int
	for _, l := range r.lines() {
		if l.Kind == catalog.KindKey {
			keyLines++
		}
	}
	if keyLines != 1 {
		t.Fatalf("the key line did not reach the catalog in this test: %d", keyLines)
	}
	// The next writer finishes the rotation: sign.key is replaced and the gap line it writes verifies.
	w, err := r.env.writer()
	if err != nil {
		t.Fatalf("a writer stopped after the failed sync: %v", err)
	}
	if err := w.Update(testCtx(), func(tx *catalog.Tx) error {
		last, _, _ := tx.Last()
		_, aerr := tx.Append(catalog.Line{Kind: catalog.KindGap, Reason: "test", SysID: last.SysID})
		return aerr
	}); err != nil {
		t.Fatalf("the next writer did not finish the rotation: %v", err)
	}
	if _, err := os.Stat(r.env.Paths.signKeyNext()); !os.IsNotExist(err) {
		t.Fatalf("sign.key.next is still there after the rotation was finished: %v", err)
	}
	if v := r.verify(); !v.OK() {
		t.Fatalf("verify after the finished rotation: %+v", v)
	}
}

// P7B6-r4-1, same class (and P7B64-r1-1 for the secrets set): a base, ClickHouse or secrets line whose fsync failed after the write is on
// the disk, so the object it names stays. Deleting it would leave a durable line whose path is gone: the off-site pull (rsync
// --files-from) fails on the missing file every run, and verify counts it as aged and says nothing, so the test looks at the file itself.
func TestAnObjectWhoseLineSyncFailedStaysNamed(t *testing.T) {
	failSync := func(f *os.File) error {
		if err := f.Sync(); err != nil {
			return err
		}
		return errors.New("test: fsync failed after the write")
	}
	check := func(t *testing.T, r *rig, kind catalog.Kind) {
		t.Helper()
		r.env.syncFile = nil
		ls := r.lines()
		last := ls[len(ls)-1]
		if last.Kind != kind {
			t.Fatalf("the line did not reach the catalog in this test: %+v", ls)
		}
		if _, err := os.Lstat(filepath.Join(r.env.Paths.Repo, filepath.FromSlash(catalog.ObjectPath(last)))); err != nil {
			t.Fatalf("the line names an object that was deleted: %v", err)
		}
		if v := r.verify(); !v.OK() || v.Aged != 0 {
			t.Fatalf("verify after the failed sync: %+v", v)
		}
	}
	t.Run("base", func(t *testing.T) {
		r := newRig(t)
		r.env.syncFile = failSync
		if _, err := r.env.BaseRun(testCtx()); err == nil {
			t.Fatal("a failed sync is a success")
		}
		check(t, r, catalog.KindBase)
	})
	t.Run("clickhouse", func(t *testing.T) {
		r, _ := chRig(t)
		r.env.syncFile = failSync
		if _, err := r.env.CHRun(testCtx()); err == nil {
			t.Fatal("a failed sync is a success")
		}
		check(t, r, catalog.KindClickHouse)
	})
	t.Run("secrets", func(t *testing.T) {
		r := secretsRig(t)
		r.env.syncFile = failSync
		if _, err := r.env.SecretsRun(testCtx(), false); err == nil {
			t.Fatal("a failed sync is a success")
		}
		check(t, r, catalog.KindSecrets)
	})
	t.Run("wal", func(t *testing.T) {
		r := newRig(t)
		walRun(t, r) // the gap line of `.on` is written before the sync starts to fail
		r.queue(seg3, "a segment")
		r.env.syncFile = failSync
		if _, err := r.env.WALRun(testCtx()); err == nil {
			t.Fatal("a failed sync is a success")
		}
		check(t, r, catalog.KindWAL)
	})
}

// P7B64-r1-2: an Append that fails before anything is written (here Validate: no size or hash) leaves no line, so its object is removed at once;
// the sync test above covers the other side, where the line is on the disk and the object stays.
func TestAnObjectWhoseAppendWroteNothingIsRemoved(t *testing.T) {
	r := newRig(t)
	w, err := r.env.writer()
	if err != nil {
		t.Fatal(err)
	}
	const name = "base-20261201T100000Z-1.zst.age"
	obj := filepath.Join(r.env.Paths.Repo, "base", name)
	if err := os.MkdirAll(filepath.Dir(obj), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(obj, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := len(r.lines())
	err = w.Update(testCtx(), func(tx *catalog.Tx) error {
		return appendOrDrop(tx, catalog.Line{Kind: catalog.KindBase, Name: name, SysID: "1"})
	})
	if err == nil {
		t.Fatal("a line without a size or a hash was appended")
	}
	if n := len(r.lines()); n != before {
		t.Fatalf("a line was written: %d lines, %d before", n, before)
	}
	if _, err := os.Lstat(obj); !os.IsNotExist(err) {
		t.Fatalf("an object without a line is still there: %v", err)
	}
}
