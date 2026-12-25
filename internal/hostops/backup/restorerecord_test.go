package backup

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

type capRec struct{ got []opsrec.Record }

func (c *capRec) Record(_ context.Context, r opsrec.Record) error {
	if err := r.Validate(); err != nil {
		return err
	}
	c.got = append(c.got, r)
	return nil
}

// TestRestoreRowCarriesTheStartRunIDAndOnlyClosedWords (9.13 item 17): the row is written under the id that Start made, so a repeat is the same row, and its
// detail passes the closed validator. Mutation: a fresh uuid in RecordRunID fails the id check; a free-text value in RestoreDetail fails Validate.
func TestRestoreRowCarriesTheStartRunIDAndOnlyClosedWords(t *testing.T) {
	rec := &capRec{}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	e := &Env{Rec: rec, Now: func() time.Time { return now }}
	st := restore.State{RunID: "11111111-2222-4333-8444-555555555555", To: "2026-12-01T10:00:00Z", NewTimeline: 3, KeyLines: 2, FactsFile: "/var/lib/ctrlz-ops/facts-x.jsonl",
		Flags: []string{"clickhouse", "secrets", "undelete:mistake"}, Rotate: []string{"a b"}}
	d := RestoreDetail(st, "ok")
	for k, want := range map[string]any{"timeline": 3, "clickhouse": true, "secrets": true, "stale_facts": false, "closing_only": false, "undelete": "mistake",
		"facts": "live", "rotate_left": 1, "key_lines": 2, "skip_clickhouse": false, "end_test_skipped": false, "base_after": "ok", "to": time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).Unix()} {
		if d[k] != want {
			t.Errorf("detail[%s] = %v (%T), want %v", k, d[k], d[k], want)
		}
	}
	if err := e.RecordRunID(context.Background(), st.RunID, opsrec.KindRestore, now.Add(-time.Hour), now, nil, d); err != nil {
		t.Fatal(err)
	}
	if err := e.RecordRunID(context.Background(), st.RunID, opsrec.KindRestore, now.Add(-time.Hour), now, nil, d); err != nil {
		t.Fatal(err)
	}
	if len(rec.got) != 2 || rec.got[0].Run.ID != st.RunID || rec.got[1].Run.ID != st.RunID || rec.got[0].Run.State != opsrec.StateOK {
		t.Fatalf("records: %+v", rec.got)
	}
	// the end of the WAL is 0, and a restore with no flags says none
	if d := RestoreDetail(restore.State{NewTimeline: 2}, "failed"); d["to"] != 0 || d["undelete"] != "none" || d["facts"] != "none" || d["base_after"] != "failed" {
		t.Errorf("empty restore: %v", d)
	}
	// a failed run is recorded failed, with the step and a closed code, under an id of its own
	if err := e.RecordRestoreFailure(context.Background(), 6, now.Add(-time.Hour), errors.New("boom /secret/path")); err != nil {
		t.Fatal(err)
	}
	f := rec.got[2].Run
	if f.State != opsrec.StateFailed || f.ID == st.RunID || f.Detail["step"] != json.Number("6") || f.Detail["code"] != "failed" {
		t.Fatalf("failure row: %+v", f)
	}
}

// TestRecordRestoreTakesTheBaseFirstAndAFailedBaseDoesNotReopenIt (9.13 item 17): the base after the restore is taken before the row is sent, the row is
// ok under the restore's own id either way, and a base that failed says so in the row and in the answer (C1R-8). Mutation: sending the row first fails
// the order check; failing the row with the base fails the second half.
func TestRecordRestoreTakesTheBaseFirstAndAFailedBaseDoesNotReopenIt(t *testing.T) {
	rec := &capRec{}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var order []string
	e := &Env{Rec: &orderRec{capRec: rec, order: &order}, Now: func() time.Time { return now }}
	e.BaseAfterRestore = func(context.Context) error { order = append(order, "base"); return nil }
	st := restore.State{RunID: "11111111-2222-4333-8444-555555555555", NewTimeline: 3}
	ok, err := e.RecordRestore(context.Background(), st, now.Add(-time.Hour), now)
	if err != nil || !ok || len(order) != 2 || order[0] != "base" || order[1] != "record" {
		t.Fatalf("ok=%v err=%v order=%v", ok, err, order)
	}
	e.BaseAfterRestore = func(context.Context) error { return errors.New("no disk") }
	ok, err = e.RecordRestore(context.Background(), st, now.Add(-time.Hour), now)
	if err != nil || ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	last := rec.got[len(rec.got)-1].Run
	if last.ID != st.RunID || last.State != opsrec.StateOK || last.Detail["base_after"] != "failed" {
		t.Fatalf("row: %+v", last)
	}
}

type orderRec struct {
	*capRec
	order *[]string
}

func (o *orderRec) Record(ctx context.Context, r opsrec.Record) error {
	*o.order = append(*o.order, "record")
	return o.capRec.Record(ctx, r)
}

// JOIN-R2-2: the row says the end test was skipped only when it failed and the restore closed over it; the flag alone, with the test passing at the last try, is no skip.
// Mutation: reading the flag alone reports a skip for a restore whose end test passed.
func TestRestoreDetailSaysTheEndTestWasSkippedOnlyWhenItFailed(t *testing.T) {
	flag := []string{"skip-end-test:mistake"}
	if d := RestoreDetail(restore.State{NewTimeline: 2, Flags: flag, EndTestFailed: []string{"https"}}, "ok"); d["end_test_skipped"] != true {
		t.Errorf("a skipped end test: %v", d)
	}
	if d := RestoreDetail(restore.State{NewTimeline: 2, Flags: flag}, "ok"); d["end_test_skipped"] != false {
		t.Errorf("a flag the test did not need: %v", d)
	}
	if d := RestoreDetail(restore.State{NewTimeline: 2, EndTestFailed: []string{"https"}}, "ok"); d["end_test_skipped"] != false {
		t.Errorf("a failed test with no flag: %v", d)
	}
}
