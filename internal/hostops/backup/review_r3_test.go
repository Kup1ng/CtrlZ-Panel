package backup

import (
	"context"
	"errors"
	"os"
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
