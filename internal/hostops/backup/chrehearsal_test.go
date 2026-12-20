package backup

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

// stagingCH is a ClickHouse that stages (answers the counts it is told) and records which suffixes were dropped.
type stagingCH struct {
	*fakeCH
	counts  map[string]int64
	failing bool
	dropped []string
	// mergedFor is how many of the first stages come back merged; stages counts the calls.
	mergedFor, stages int
}

func (s *stagingCH) Stage(_ context.Context, _, suffix string) (StageResult, error) {
	if s.failing {
		return StageResult{}, errors.New("backup: ClickHouse did not report the restore as done")
	}
	if suffix != CHSuffixRehearsal {
		return StageResult{}, errors.New("a rehearsal staged under another suffix")
	}
	s.stages++
	res := StageResult{Rows: map[string]int64{}, Parts: map[string]int64{}}
	for _, tb := range CHBackupTables() {
		res.Rows[tb], res.Parts[tb] = s.counts[tb], 2 // zipBody holds two parts of each table
	}
	if s.stages <= s.mergedFor {
		// A background merge joined the two parts and summed equal keys before the count: fewer rows and one part.
		res.Rows["counts_5m"], res.Parts["counts_5m"] = s.counts["counts_5m"]-3, 1
	}
	return res, nil
}

func (s *stagingCH) DropStaged(_ context.Context, suffix string) error {
	s.dropped = append(s.dropped, suffix)
	return nil
}

func zipBody(t *testing.T, perTable int) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, tb := range CHBackupTables() {
		w, _ := zw.Create("data/ctrlz/" + tb + "/all_1_1_0/count.txt")
		_, _ = w.Write([]byte("5"))
		w, _ = zw.Create("data/ctrlz/" + tb + "/all_2_2_0/count.txt")
		_, _ = w.Write([]byte("2"))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestCHRehearsalCheckComparesStagedCountsWithTheZip (9.10 check 7): every table's staged count() must equal the sum of count.txt in the zip, the staged tables
// are dropped before and after on every exit, and nothing of the live names is touched. Mutation: comparing nothing fails the mismatch row; skipping the
// deferred drop fails the dropped-twice check on the failing rows.
func TestCHRehearsalCheckComparesStagedCountsWithTheZip(t *testing.T) {
	for _, c := range []struct {
		name    string
		tweak   func(counts map[string]int64) bool // returns Stage failing
		wantErr string
	}{
		{"every table matches", func(map[string]int64) bool { return false }, ""},
		{"a table with a different count", func(m map[string]int64) bool { m["counts_5m"] = 8; return false }, "counts_5m"},
		{"the stage fails", func(map[string]int64) bool { return true }, "did not report"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, f := chRig(t)
			f.body = zipBody(t, 7)
			st := &stagingCH{fakeCH: f, counts: map[string]int64{}}
			for _, tb := range CHBackupTables() {
				st.counts[tb] = 7
			}
			st.failing = c.tweak(st.counts)
			r.env.CH = st
			if _, err := r.env.CHRun(testCtx()); err != nil {
				t.Fatal(err)
			}
			facts, err := r.env.CHRehearsalCheck(testCtx(), r.ids, r.lines())
			switch {
			case c.wantErr == "" && (err != nil || len(facts) != len(CHBackupTables())):
				t.Fatalf("%v %v", facts, err)
			case c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)):
				t.Fatalf("want an error with %q, got %v", c.wantErr, err)
			}
			if len(st.dropped) != 2 || st.dropped[0] != CHSuffixRehearsal || st.dropped[1] != CHSuffixRehearsal {
				t.Fatalf("dropped %v, want the rehearsal suffix before and after", st.dropped)
			}
			if got := leftOnDisk(t, r.env.Paths.CHBackups); len(got) != 0 { // no plain copy of the set is left on the volume
				t.Fatalf("on the volume: %v", got)
			}
		})
	}
}

// A background merge of a SummingMergeTree between the RESTORE and the count lowers count() below the sum of count.txt on a healthy server (C1R-r3 R2-3).
// The part count tells that case from a wrong table: a merged stage is staged again and the check holds, and a table that stays merged three times is a
// failure that names it. Fails when the part count is not read (the first case would then report counts_5m as wrong), and when the retry is unbounded.
func TestCHRehearsalCheckStagesAgainWhenMerged(t *testing.T) {
	for _, c := range []struct {
		name      string
		mergedFor int
		wantErr   bool
		stages    int
	}{
		{"merged once", 1, false, 2},
		{"merged twice", 2, false, 3},
		{"merged every time", 99, true, chStageTries},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, f := chRig(t)
			f.body = zipBody(t, 7)
			st := &stagingCH{fakeCH: f, counts: map[string]int64{}, mergedFor: c.mergedFor}
			for _, tb := range CHBackupTables() {
				st.counts[tb] = 7
			}
			r.env.CH = st
			if _, err := r.env.CHRun(testCtx()); err != nil {
				t.Fatal(err)
			}
			_, err := r.env.CHRehearsalCheck(testCtx(), r.ids, r.lines())
			if (err != nil) != c.wantErr || (err != nil && !strings.Contains(err.Error(), "counts_5m")) {
				t.Fatalf("%v", err)
			}
			if st.stages != c.stages {
				t.Fatalf("%d stages, want %d", st.stages, c.stages)
			}
		})
	}
}
