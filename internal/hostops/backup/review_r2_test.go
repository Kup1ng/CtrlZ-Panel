package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// Tests of review round 2 of package B6 (P7B6-r2-*).

// P7B6-r2-1, r2-3: a sign.key.next that RotateSign wrote only in part (a crash after the exclusive create, a full disk) is named by no key
// line. It must not stop the catalog writers, which every minute run uses, and RotateSign itself must clear it.
func TestATornPendingKeyStopsNoWriterAndRotateSignClearsIt(t *testing.T) {
	good, err := catalog.GenerateKey(randReader{})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		"empty":     {},
		"truncated": good.Text()[:len(good.Text())/2],
		"garbage":   []byte("not a key\n"),
		"oversized": make([]byte, 5000),
	}
	for name, content := range cases {
		r := secretsRig(t)
		if _, err := r.env.SecretsRun(testCtx(), false); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(r.env.Paths.signKeyNext(), content, 0o600); err != nil {
			t.Fatal(err)
		}
		before := len(r.lines())
		// The path of every writer: a plain update takes the Resolve step first.
		w, err := r.env.writer()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		err = w.Update(testCtx(), func(tx *catalog.Tx) error {
			last, _, _ := tx.Last()
			_, aerr := tx.Append(catalog.Line{Kind: catalog.KindGap, Reason: "test", SysID: last.SysID})
			return aerr
		})
		if err != nil {
			t.Fatalf("%s: a torn pending key stopped a writer: %v", name, err)
		}
		if len(r.lines()) != before+1 {
			t.Fatalf("%s: the line was not written", name)
		}
		// The torn file was left alone by the writer, which must never delete a private key on a guess.
		if _, err := os.Stat(r.env.Paths.signKeyNext()); err != nil {
			t.Fatalf("%s: the writer removed the pending file: %v", name, err)
		}
		res, err := r.env.RotateSign(testCtx())
		if err != nil || res.Resumed {
			t.Fatalf("%s: rotate: %+v %v", name, res, err)
		}
		if _, err := os.Stat(r.env.Paths.signKeyNext()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: the pending file is still there: %v", name, err)
		}
		if v := r.verify(); !v.OK() {
			t.Fatalf("%s: the chain does not verify after the rotation: %+v", name, v)
		}
	}
}

// P7B6-r2-3: a write that fails leaves no file behind, so the retry is not blocked by its own exclusive create.
func TestWriteNewRemovesTheFileOfAFailedWrite(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "k")
	if err := writeNew(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeNew(p, []byte("y"), 0o600); err == nil {
		t.Fatal("an existing file was replaced")
	}
	if b, _ := os.ReadFile(p); string(b) != "x" {
		t.Fatalf("the existing file changed: %q", b)
	}
}

// P7B6-r2-2: restore.json with a finished_at that is not a time keeps the restore open for the minute run and the status row, as it does
// for the lock.
func TestAPlaceholderFinishedAtKeepsTheRestoreOpenForTheMinuteRun(t *testing.T) {
	for _, doc := range []string{
		`{"version":1,"started_at":"2026-12-01T09:00:00Z","finished_at":"pending"}`,
		`{"version":1,"started_at":"2026-12-01T09:00:00Z","finished_at":false}`,
	} {
		r := newRig(t)
		rec := &memRec{}
		r.env.Rec = rec
		if err := os.MkdirAll(r.env.Paths.Ops, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(r.env.Paths.Ops, "restore.json"), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := r.env.Tick(testCtx(), nil); err != nil {
			t.Fatal(err)
		}
		if len(r.heads()) != 0 {
			t.Fatalf("%s: a head was written over a restore that is not finished", doc)
		}
		if ss := rec.statuses(); len(ss) != 1 || !ss[0].RestoreOpen {
			t.Fatalf("%s: the status row does not say the restore is open: %+v", doc, ss)
		}
	}
}

type recipNote struct{ old, new string }

// P7B6-r2-4: while the note keeps failing, every recipient set that backups were encrypted to reaches the chained log once the admin is
// back: A to B to C as two rows, and A to B and back to A as two rows as well.
func TestEveryRecipientChangeIsNotedEvenWhenTheFileChangesAgainBeforeANoteGoesThrough(t *testing.T) {
	for _, revert := range []bool{false, true} {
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
		orig, err := os.ReadFile(r.env.Paths.RecipientsFile())
		if err != nil {
			t.Fatal(err)
		}
		b, c := newRig(t), newRig(t)
		if err := os.WriteFile(r.env.Paths.RecipientsFile(), b.recips, 0o640); err != nil {
			t.Fatal(err)
		}
		r.now = r.now.Add(time.Minute)
		if _, err := r.env.WALRun(ctx); err != nil {
			t.Fatal(err)
		}
		next := c.recips
		if revert {
			next = orig
		}
		if err := os.WriteFile(r.env.Paths.RecipientsFile(), next, 0o640); err != nil {
			t.Fatal(err)
		}
		r.now = r.now.Add(time.Minute)
		if _, err := r.env.WALRun(ctx); err != nil {
			t.Fatal(err)
		}
		if len(notes) != 0 {
			t.Fatal("a note went through while the admin was down")
		}
		failing = false
		r.now = r.now.Add(time.Minute)
		if _, err := r.env.WALRun(ctx); err != nil {
			t.Fatal(err)
		}
		if len(notes) != 2 {
			t.Fatalf("revert=%v: %d notes, want one for each change: %+v", revert, len(notes), notes)
		}
		if notes[0].old == notes[0].new || notes[1].old != notes[0].new || notes[1].old == notes[1].new {
			t.Fatalf("revert=%v: the notes do not chain: %+v", revert, notes)
		}
		if revert && notes[1].new != notes[0].old {
			t.Fatalf("the way back to the first set was not noted: %+v", notes)
		}
		r.now = r.now.Add(time.Minute)
		if _, err := r.env.WALRun(ctx); err != nil || len(notes) != 2 {
			t.Fatalf("a note twice: %d %v", len(notes), err)
		}
	}
}
