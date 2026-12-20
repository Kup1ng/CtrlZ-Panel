package backup

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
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

// J4: check 7 on a machine with no panel runs the unchanged CHRehearsalCheck through the client verb of the rig's ClickHouse, and the plain zip lands in the rig's
// own backups directory, not in the live volume. Mutation: a check that fell back to `chclient` would stage on a ClickHouse that is not there.
func TestCHRehearsalCheckOnTheRigsClickHouse(t *testing.T) {
	r, f := chRig(t)
	f.body = zipBody(t, 7)
	if _, err := r.env.CHRun(testCtx()); err != nil {
		t.Fatal(err)
	}
	rigDir := filepath.Join(t.TempDir(), "ch", "backups")
	if err := os.MkdirAll(rigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	be := *r.env
	be.Paths.CHBackups = rigDir
	run := &chScript{}
	be.CH = &watchedCH{ScriptCH: ScriptCH{Run: run, Script: "/s/host-rehearsal.sh", Client: []string{"ch-client"}}, dir: rigDir, seen: map[string]bool{}}
	// The fake server answers the zip's own numbers: two parts of seven rows in each table.
	run.counts, run.nParts = "", "2"
	for _, tb := range CHBackupTables() {
		run.counts += "n\t" + tb + "\t7\n"
	}
	if facts, err := be.CHRehearsalCheck(testCtx(), r.ids, r.lines()); err != nil || facts["counts_5m"] != 7 {
		t.Fatalf("%v %v", facts, err)
	}
	for _, cl := range run.clients {
		if len(cl) != 1 || cl[0] != "ch-client" {
			t.Fatalf("a call ran %v", cl)
		}
	}
	if len(run.clients) == 0 {
		t.Fatal("the rig's client was never called")
	}
	if got := leftOnDisk(t, r.env.Paths.CHBackups); len(got) != 0 {
		t.Errorf("the live volume was written: %v", got)
	}
	if got := leftOnDisk(t, rigDir); len(got) != 0 {
		t.Errorf("a plain copy is left in the rig's directory: %v", got)
	}
}

// watchedCH delegates to a ScriptCH and notes that the zip was in the rig's directory when the stage ran.
type watchedCH struct {
	ScriptCH
	dir  string
	seen map[string]bool
}

func (w *watchedCH) Stage(ctx context.Context, name, suffix string) (StageResult, error) {
	if _, err := os.Stat(filepath.Join(w.dir, name)); err != nil {
		return StageResult{}, errors.New("the zip is not in the rig's directory")
	}
	return w.ScriptCH.Stage(ctx, name, suffix)
}

func (w *watchedCH) Backup(context.Context, string) error { return errors.New("not a backup") }

// dedupZipBody is a set written with ClickHouse's default file deduplication (every set before CHBackupSettings): the first part of each table keeps its count.txt, and
// the second part, whose count.txt equalled the first's in size and checksum, has only the files that differ and none for the count.
func dedupZipBody(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, tb := range CHBackupTables() {
		w, _ := zw.Create("data/ctrlz/" + tb + "/all_1_1_0/count.txt")
		_, _ = w.Write([]byte("5"))
		w, _ = zw.Create("data/ctrlz/" + tb + "/all_1_1_0/checksums.txt")
		_, _ = w.Write([]byte("a"))
		w, _ = zw.Create("data/ctrlz/" + tb + "/all_2_2_0/checksums.txt")
		_, _ = w.Write([]byte("b"))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// JN3-1: a ClickHouse set that is already in the repository was written with the default deduplication, so its zip names fewer rows than the table holds (the lab saw 0 of
// 7). Check 7 must not call that a damaged set: staged rows above the zip's sum answer ErrCHCountsLowerBound with the facts kept (the caller makes it `partial`), rows below
// it are still a failure, and a stage with fewer parts than the part directories is a merge and is staged again. Fails if a deduplicated zip is judged by equality (the first
// case would be a failure with no sentinel), if the sentinel hides rows below the sum, or if the part check kept `!=` (two stages would be needed, and 3 tries fail).
func TestCHRehearsalCheckOfADeduplicatedZipIsALowerBound(t *testing.T) {
	for _, c := range []struct {
		name      string
		rows      int64
		parts     int64
		mergedFor int
		wantErr   func(error) bool
		stages    int
	}{
		{"more rows than the zip names", 7, 2, 0, func(e error) bool { return errors.Is(e, ErrCHCountsLowerBound) }, 1},
		{"as many rows as the zip names", 5, 2, 0, func(e error) bool { return e == nil }, 1},
		{"fewer rows than the zip names", 4, 2, 0, func(e error) bool {
			return e != nil && !errors.Is(e, ErrCHCountsLowerBound) && strings.Contains(e.Error(), "do not hold")
		}, 1},
		{"a part more than the directories", 7, 3, 0, func(e error) bool { return errors.Is(e, ErrCHCountsLowerBound) }, 1},
		{"merged once", 7, 2, 1, func(e error) bool { return errors.Is(e, ErrCHCountsLowerBound) }, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, f := chRig(t)
			f.body = dedupZipBody(t)
			st := &dedupStageCH{stagingCH: &stagingCH{fakeCH: f, counts: map[string]int64{}, mergedFor: c.mergedFor}, rows: c.rows, parts: c.parts}
			r.env.CH = st
			if _, err := r.env.CHRun(testCtx()); err != nil {
				t.Fatal(err)
			}
			facts, err := r.env.CHRehearsalCheck(testCtx(), r.ids, r.lines())
			if !c.wantErr(err) {
				t.Fatalf("%v", err)
			}
			if st.stages != c.stages || len(facts) != len(CHBackupTables()) || int64(facts["counts_5m"]) != c.rows {
				t.Fatalf("%d stages, facts %v", st.stages, facts)
			}
			if len(st.dropped) != 2 {
				t.Fatalf("dropped %v", st.dropped)
			}
		})
	}
}

// dedupStageCH stages a table with the given rows and parts, and one part fewer for the first mergedFor stages.
type dedupStageCH struct {
	*stagingCH
	rows, parts int64
}

func (d *dedupStageCH) Stage(_ context.Context, _, _ string) (StageResult, error) {
	d.stages++
	res := StageResult{Rows: map[string]int64{}, Parts: map[string]int64{}}
	for _, tb := range CHBackupTables() {
		res.Rows[tb], res.Parts[tb] = d.rows, d.parts
	}
	if d.stages <= d.mergedFor {
		res.Parts["counts_5m"]--
	}
	return res, nil
}

// A zip whose parts lack a count.txt is told from a whole one by its part directories, and a whole zip is not deduped. Fails if the part directories are not read.
func TestZipTotalsToldADeduplicatedZip(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "d.zip"), dedupZipBody(t), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "w.zip"), zipBody(t, 7), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := zipTotals(dir, "d.zip")
	if err != nil || !d.deduped || d.dirs["counts_5m"] != 2 || d.rows["counts_5m"] != 5 || d.parts["counts_5m"] != 1 {
		t.Fatalf("%+v %v", d, err)
	}
	w, err := zipTotals(dir, "w.zip")
	if err != nil || w.deduped || w.rows["counts_5m"] != 7 {
		t.Fatalf("%+v %v", w, err)
	}
}

// mixedZipBody is a set where only counts_5m lost its second count.txt to deduplication; every other table has a count.txt in each part (sum 7, two parts).
func mixedZipBody(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, tb := range CHBackupTables() {
		w, _ := zw.Create("data/ctrlz/" + tb + "/all_1_1_0/count.txt")
		_, _ = w.Write([]byte("5"))
		w, _ = zw.Create("data/ctrlz/" + tb + "/all_2_2_0/checksums.txt")
		_, _ = w.Write([]byte("b"))
		if tb != "counts_5m" {
			w, _ = zw.Create("data/ctrlz/" + tb + "/all_2_2_0/count.txt")
			_, _ = w.Write([]byte("2"))
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// mixedStageCH stages the sums of mixedZipBody, plus extra rows on the tables named in extra.
type mixedStageCH struct {
	*stagingCH
	extra map[string]int64
}

func (m *mixedStageCH) Stage(_ context.Context, _, _ string) (StageResult, error) {
	m.stages++
	res := StageResult{Rows: map[string]int64{}, Parts: map[string]int64{}}
	for _, tb := range CHBackupTables() {
		res.Rows[tb], res.Parts[tb] = 7+m.extra[tb], 2
	}
	res.Rows["counts_5m"] = 5 + m.extra["counts_5m"]
	return res, nil
}

// JN4-3: the lower bound is a property of a table, not of the zip. In a zip where only counts_5m is deduplicated, rows above its sum are partial, and rows above the sum of a
// table that has a count.txt in every part are still a failure. Mutation: one flag for the zip answers the second case with the sentinel.
func TestCHRehearsalCheckJudgesTheLowerBoundPerTable(t *testing.T) {
	for _, c := range []struct {
		name  string
		extra map[string]int64
		want  func(error) bool
	}{
		{"extra rows of the deduplicated table", map[string]int64{"counts_5m": 3}, func(e error) bool { return errors.Is(e, ErrCHCountsLowerBound) }},
		{"extra rows of a fully counted table", map[string]int64{"agg_geo": 1}, func(e error) bool {
			return e != nil && !errors.Is(e, ErrCHCountsLowerBound) && strings.Contains(e.Error(), "agg_geo")
		}},
		{"both", map[string]int64{"counts_5m": 3, "agg_geo": 1}, func(e error) bool {
			return e != nil && !errors.Is(e, ErrCHCountsLowerBound) && strings.Contains(e.Error(), "agg_geo")
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, f := chRig(t)
			f.body = mixedZipBody(t)
			r.env.CH = &mixedStageCH{stagingCH: &stagingCH{fakeCH: f, counts: map[string]int64{}}, extra: c.extra}
			if _, err := r.env.CHRun(testCtx()); err != nil {
				t.Fatal(err)
			}
			if _, err := r.env.CHRehearsalCheck(testCtx(), r.ids, r.lines()); !c.want(err) {
				t.Fatalf("%v", err)
			}
		})
	}
}
