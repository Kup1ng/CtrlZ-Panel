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
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

// Tests of review round 1 of package B6 (P7B6-r1-*). Each one is named after the behaviour the finding showed missing.

// P7B6-r1-1, r1-16: while restore.json is open the minute run writes segments and the status row only. A head line over a half-restored
// database would be signed with a hash the database no longer holds, and a secrets set would be made of half-restored files.
func TestTickWritesNoHeadAndNoSecretsSetWhileARestoreIsOpen(t *testing.T) {
	r := newRig(t)
	rec := &memRec{}
	r.env.Rec = rec
	dir := filepath.Join(filepath.Dir(r.env.Paths.Repo), "secrets-src")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "jwt_key"), []byte("not-a-real-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.env.Paths.SecretsDir = dir
	if err := os.MkdirAll(r.env.Paths.Ops, 0o700); err != nil {
		t.Fatal(err)
	}
	open := filepath.Join(r.env.Paths.Ops, "restore.json")
	if err := os.WriteFile(open, []byte(`{"version":1,"started_at":"2026-12-01T09:00:00Z","step":4}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.env.Tick(testCtx(), nil); err != nil {
		t.Fatal(err)
	}
	if len(r.heads()) != 0 || len(r.lineKinds(catalog.KindSecrets)) != 0 {
		t.Fatalf("a restore is open and the run wrote %d heads and %d secrets sets", len(r.heads()), len(r.lineKinds(catalog.KindSecrets)))
	}
	ss := rec.statuses()
	if len(ss) != 1 || !ss[0].RestoreOpen {
		t.Fatalf("the status row does not say a restore is open: %+v", ss)
	}
	// A restore.json that does not read keeps the restore open, the way the lock reads it.
	if err := os.WriteFile(open, []byte(`{not json`), 0o600); err != nil {
		t.Fatal(err)
	}
	r.now = r.now.Add(time.Minute)
	if err := r.env.Tick(testCtx(), nil); err != nil {
		t.Fatal(err)
	}
	if len(r.heads()) != 0 {
		t.Fatal("a restore.json that does not read let a head through")
	}
	// Once it is finished the steps run again.
	if err := os.WriteFile(open, []byte(`{"version":1,"started_at":"2026-12-01T09:00:00Z","finished_at":"2026-12-01T09:30:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r.now = r.now.Add(time.Minute)
	if err := r.env.Tick(testCtx(), nil); err != nil {
		t.Fatal(err)
	}
	if len(r.heads()) != 1 || len(r.lineKinds(catalog.KindSecrets)) != 1 {
		t.Fatalf("after the restore: %d heads, %d secrets sets", len(r.heads()), len(r.lineKinds(catalog.KindSecrets)))
	}
}

// P7B6-r1-9: the status row is written every five minutes, not every minute; a run that found something the watch must hear of at once
// writes it without waiting.
func TestStatusRowIsPacedToFiveMinutes(t *testing.T) {
	r := newRig(t)
	rec := &memRec{}
	r.env.Rec = rec
	ctx := testCtx()
	for i := 0; i < 11; i++ {
		if err := r.env.Tick(ctx, nil); err != nil {
			t.Fatal(err)
		}
		r.now = r.now.Add(time.Minute)
	}
	if n := len(rec.statuses()); n != 3 {
		t.Fatalf("%d status rows in eleven minutes, want 3 (minutes 0, 5 and 10)", n)
	}
	before := len(rec.statuses())
	if err := r.env.Tick(ctx, &WALReport{Conflicts: []string{"x"}}); err != nil {
		t.Fatal(err)
	}
	if len(rec.statuses()) != before+1 {
		t.Fatal("a conflict waited for the next period")
	}
	// A failed send still moves the pace: the row waits in pending/, and the next minutes do not rebuild it.
	rec.fail = true
	r.now = r.now.Add(10 * time.Minute)
	if err := r.env.Tick(ctx, nil); err == nil {
		t.Fatal("a failed send is silent")
	}
	r.now = r.now.Add(time.Minute)
	if err := r.env.Tick(ctx, nil); err != nil {
		t.Fatalf("the minute after a failed send tried again: %v", err)
	}
}

// P7B6-r1-3, r1-11: a catalog writer that was built before a rotation signs the lines after the key line with the new key, and the state a
// crash leaves (key line in the catalog, sign.key.next not yet renamed) is finished by the next writer, whoever it is.
func TestAWriterBuiltBeforeARotationSignsWithTheNewKey(t *testing.T) {
	r := secretsRig(t)
	if _, err := r.env.SecretsRun(testCtx(), false); err != nil {
		t.Fatal(err)
	}
	w, err := r.env.writer() // a wal run that loaded the old key before the lock
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.env.RotateSign(testCtx()); err != nil {
		t.Fatal(err)
	}
	rc, err := r.env.loadRecipients()
	if err != nil {
		t.Fatal(err)
	}
	if err := r.env.gap(testCtx(), w, rc, "queue"); err != nil {
		t.Fatal(err)
	}
	keys, err := r.env.LocalKeys()
	if err != nil {
		t.Fatal(err)
	}
	if rep, err := r.env.Verify(testCtx(), keys, nil, true); err != nil || !rep.OK() {
		t.Fatalf("the chain after a line of the old writer: %v %+v", err, rep.Problems)
	}
}

func TestACrashBetweenTheKeyLineAndTheRenameIsFinishedByTheNextWriter(t *testing.T) {
	for _, withVerifyPub := range []bool{false, true} {
		r := secretsRig(t)
		if _, err := r.env.SecretsRun(testCtx(), false); err != nil {
			t.Fatal(err)
		}
		old, err := r.env.loadSigner()
		if err != nil {
			t.Fatal(err)
		}
		next, err := catalog.GenerateKey(randReader{})
		if err != nil {
			t.Fatal(err)
		}
		w, err := r.env.writer()
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Update(testCtx(), func(tx *catalog.Tx) error {
			last, _, _ := tx.Last()
			_, err := tx.Append(catalog.Line{Kind: catalog.KindKey, NewKey: next.PublicBase64(), SysID: last.SysID})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(r.env.Paths.signKeyNext(), next.Text(), 0o600); err != nil {
			t.Fatal(err)
		}
		if withVerifyPub {
			// The state after the verify.pub write and before the rename.
			if _, err := r.env.recordVerifyPub(old, next); err != nil {
				t.Fatal(err)
			}
		}
		// The timer comes first, as at boot: it must sign with the new key and finish the rename.
		if _, err := r.env.WALRun(testCtx()); err != nil {
			t.Fatal(err)
		}
		if _, err := r.env.SecretsRun(testCtx(), true); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(r.env.Paths.signKeyNext()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("sign.key.next stays: %v", err)
		}
		now, err := r.env.loadSigner()
		if err != nil || now.PublicBase64() != next.PublicBase64() {
			t.Fatalf("sign.key is not the key the line names: %v", err)
		}
		keys, err := r.env.LocalKeys()
		if err != nil || len(keys) != 2 {
			t.Fatalf("withVerifyPub=%v: %d local keys, want both halves (verify.pub written before the rename): %v", withVerifyPub, len(keys), err)
		}
		if rep, err := r.env.Verify(testCtx(), keys, nil, true); err != nil || !rep.OK() {
			t.Fatalf("withVerifyPub=%v: the chain: %v %+v", withVerifyPub, err, rep.Problems)
		}
		// Running the command now is a new rotation, and the key that was finished is not thrown away by it.
		if res, err := r.env.RotateSign(testCtx()); err != nil || res.Resumed {
			t.Fatalf("%+v %v", res, err)
		}
	}
}

// P7B6-r1-11: a pending key that a key line names is never deleted by a run that finds the key line is not the last line any more.
func TestAPendingKeyThatALineNamesSurvivesLinesWrittenAfterIt(t *testing.T) {
	r := secretsRig(t)
	if _, err := r.env.SecretsRun(testCtx(), false); err != nil {
		t.Fatal(err)
	}
	next, err := catalog.GenerateKey(randReader{})
	if err != nil {
		t.Fatal(err)
	}
	w, err := r.env.writer()
	if err != nil {
		t.Fatal(err)
	}
	// The old writer signed the key line, and a later line follows it from the wal timer, before anyone ran the command again.
	if err := w.Update(testCtx(), func(tx *catalog.Tx) error {
		last, _, _ := tx.Last()
		if _, err := tx.Append(catalog.Line{Kind: catalog.KindKey, NewKey: next.PublicBase64(), SysID: last.SysID}); err != nil {
			return err
		}
		_, err := tx.Append(catalog.Line{Kind: catalog.KindGap, Reason: "queue", SysID: last.SysID, Rcpt: last.Rcpt})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.env.Paths.signKeyNext(), next.Text(), 0o600); err != nil {
		t.Fatal(err)
	}
	if res, err := r.env.RotateSign(testCtx()); err != nil || !res.Resumed {
		t.Fatalf("%+v %v", res, err)
	}
	now, err := r.env.loadSigner()
	if err != nil || now.PublicBase64() != next.PublicBase64() {
		t.Fatalf("the key a line names was dropped: %v", err)
	}
}

// P7B6-r1-7, r1-15: a recipients note that could not be sent is sent again by the next run, and the time the status row reports is the
// time of the change and not of the retry.
func TestRecipientsNoteIsRetriedUntilItGoesThrough(t *testing.T) {
	r := newRig(t)
	failing := true
	var notes int
	r.env.Note = func(_ context.Context, ev string, _ map[string]string) error {
		if ev != "backup.recipients" {
			return nil
		}
		if failing {
			return errors.New("admin is down")
		}
		notes++
		return nil
	}
	ctx := testCtx()
	if _, err := r.env.WALRun(ctx); err != nil {
		t.Fatal(err)
	}
	other := newRig(t)
	if err := os.WriteFile(r.env.Paths.RecipientsFile(), other.recips, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := r.env.WALRun(ctx); err != nil {
		t.Fatal(err)
	}
	changed := readStamp(t, filepath.Join(r.env.Paths.Ops, "recipients.changed"))
	r.now = r.now.Add(time.Minute)
	if _, err := r.env.WALRun(ctx); err != nil {
		t.Fatal(err)
	}
	if notes != 0 {
		t.Fatal("a note went through while the admin was down")
	}
	if got := readStamp(t, filepath.Join(r.env.Paths.Ops, "recipients.changed")); got != changed {
		t.Fatalf("a retry moved the time of the change: %q -> %q", changed, got)
	}
	failing = false
	r.now = r.now.Add(time.Minute)
	if _, err := r.env.WALRun(ctx); err != nil || notes != 1 {
		t.Fatalf("the note was not sent once the admin was back: %d %v", notes, err)
	}
	if _, err := r.env.WALRun(ctx); err != nil || notes != 1 {
		t.Fatalf("a note twice: %d %v", notes, err)
	}
}

func readStamp(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// P7B6-r1-5, r1-13: the plain copy of a ClickHouse BACKUP goes to the Docker disk, which holds the databases; a run that would fill it is
// refused before BACKUP runs, even on the first run, and whatever room the repository has.
func TestCHRunRefusedWithoutRoomOnTheDiskOfThePlainCopy(t *testing.T) {
	r, f := chRig(t)
	d := disks{r.env.Paths.Repo: {50 << 30, 100 << 30}, r.env.Paths.CHBackups: {MinFreeBytes - 1, 100 << 30}}
	r.env.Disk = d.read
	if _, err := r.env.CHRun(testCtx()); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("the first run on a full Docker disk: %v", err)
	}
	if len(f.names) != 0 {
		t.Fatal("BACKUP ran with no room for its copy")
	}
	d[r.env.Paths.CHBackups] = [2]uint64{50 << 30, 100 << 30}
	if _, err := r.env.CHRun(testCtx()); err != nil {
		t.Fatalf("with room: %v", err)
	}
	// With one object behind it the guess is its size: a disk with room for the margin but not for the copy is refused.
	r.now = r.now.Add(time.Hour)
	last := r.lineKinds(catalog.KindClickHouse)[0].Size
	d[r.env.Paths.CHBackups] = [2]uint64{uint64(last) + MinFreeBytes - 1, 100 << 30}
	if _, err := r.env.CHRun(testCtx()); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("a Docker disk too small for the next copy: %v", err)
	}
	if len(f.names) != 1 {
		t.Fatalf("BACKUP ran %d times", len(f.names))
	}
}

// P7B6-r1-8: a run whose ops-record could not be sent is not a failed run; the record waits in pending/.
func TestARunWhoseRecordCouldNotBeSentIsNotAFailedRun(t *testing.T) {
	r, _ := chRig(t)
	rec := &memRec{fail: true}
	r.env.Rec = rec
	rep, err := r.env.CHRecorded(testCtx())
	if err != nil {
		t.Fatalf("the run failed because its record was not sent: %v", err)
	}
	if rep.RecordErr == nil || rep.Object == "" {
		t.Fatalf("the unsent record is not reported: %+v", rep)
	}
	brep, berr := r.env.BaseRecorded(testCtx())
	if berr != nil || brep.RecordErr == nil {
		t.Fatalf("base: %+v %v", brep, berr)
	}
}

// P7B6-r1-19: after `backup init` a catalog that cannot be read or that is still empty a good while later is a failed check, and the first
// minutes of a new repository are not.
func TestStatusOfARepositoryThatLostItsCatalog(t *testing.T) {
	r := newRig(t)
	ctx := testCtx()
	st, err := r.env.BuildStatus(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if st.VerifyOK != nil {
		t.Fatalf("a new repository with no line yet is a failed check: %+v", st.VerifyOK)
	}
	r.now = r.now.Add(EmptyCatalogGrace + time.Minute)
	st, err = r.env.BuildStatus(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if st.VerifyOK == nil || *st.VerifyOK {
		t.Fatal("a catalog with no line a quarter of an hour after init says nothing is wrong")
	}
	if err := os.RemoveAll(r.env.Paths.Repo); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.env.Paths.Repo, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err = r.env.BuildStatus(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if st.VerifyOK == nil || *st.VerifyOK {
		t.Fatal("an unreadable catalog says nothing is wrong")
	}
	_ = opsrec.Status{}
}

// P7B6-r1-6: the rotation of the catalog key is written to the chained log first, and nothing changes when that cannot be done.
func TestRotateSignWritesItsAuditNoteFirstAndStopsWithoutIt(t *testing.T) {
	r := secretsRig(t)
	if _, err := r.env.SecretsRun(testCtx(), false); err != nil {
		t.Fatal(err)
	}
	before := len(r.lines())
	oldKey, err := os.ReadFile(r.env.Paths.signKey())
	if err != nil {
		t.Fatal(err)
	}
	r.env.Note = func(context.Context, string, map[string]string) error { return errors.New("admin is down") }
	if _, err := r.env.RotateSign(testCtx()); err == nil {
		t.Fatal("a rotation went on without its audit note")
	}
	now, _ := os.ReadFile(r.env.Paths.signKey())
	if len(r.lines()) != before || string(now) != string(oldKey) {
		t.Fatal("a refused rotation changed the catalog or the key")
	}
	if _, err := os.Stat(r.env.Paths.signKeyNext()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a refused rotation left a pending key")
	}
	var events []string
	r.env.Note = func(_ context.Context, ev string, f map[string]string) error {
		events = append(events, ev)
		if len(f) != 0 {
			t.Errorf("the note carries fields: %v", f)
		}
		return nil
	}
	if _, err := r.env.RotateSign(testCtx()); err != nil || len(events) != 1 || events[0] != "key.backup_rotated" {
		t.Fatalf("events %v, err %v", events, err)
	}
}
