package rehearse

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeRig struct {
	// answers by check number; a missing one is ok
	answers  map[int]error
	ran      []int
	cleaned  int
	cleanErr error
	cancel   func() // called when this check runs, to cancel the run's context
	cancelAt int
}

func (f *fakeRig) Check(_ context.Context, n int) (map[string]int, error) {
	f.ran = append(f.ran, n)
	if f.cancel != nil && n == f.cancelAt {
		f.cancel()
	}
	return map[string]int{"n": n}, f.answers[n]
}
func (f *fakeRig) Cleanup(context.Context) error { f.cleaned++; return f.cleanErr }

func cfgFor(t *testing.T, rig Rig) Config {
	t.Helper()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	return Config{Rig: rig, Ops: t.TempDir(), Now: func() time.Time { now = now.Add(time.Second); return now }, Release: "1.0.0", Sizes: map[string]int{"base_bytes": 5}}
}

// Only a rehearsal in which all ten checks are ok is good, and only a good one may be recorded as an ok run; the record on disk is the one
// the hash describes.
func TestAGoodRehearsalIsAllTenOK(t *testing.T) {
	rig := &fakeRig{}
	c := cfgFor(t, rig)
	rep, err := Run(context.Background(), c)
	if err != nil || !rep.Good || len(rep.Results) != 10 || rig.cleaned != 1 {
		t.Fatalf("%+v %v cleaned=%d", rep, err, rig.cleaned)
	}
	b, err := os.ReadFile(rep.File)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != rep.SHA256 {
		t.Fatal("the hash is not of the file")
	}
	var back Report
	if json.Unmarshal(b, &back) != nil || !back.Good || back.Results[9].Facts["base_bytes"] != 5 || back.Release != "1.0.0" {
		t.Fatalf("record: %s", b)
	}
	if fi, _ := os.Stat(rep.File); fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Errorf("the record has mode %v", fi.Mode())
	}
	d := rep.Detail()
	if d["good"] != true || d["check_1"] != "ok" || d["check_10"] != "ok" || d["sha256"] != rep.SHA256 {
		t.Fatalf("detail %v", d)
	}
}

// A check that is not built, or built in part, makes the run not good: the clock of RehearsalDueAt must never move for a rehearsal that did
// not look at everything.
func TestANotBuiltCheckMakesTheRunFail(t *testing.T) {
	for name, e := range map[string]error{"not built": ErrNotBuilt, "partial": ErrPartial} {
		rig := &fakeRig{answers: map[int]error{6: e}}
		rep, err := Run(context.Background(), cfgFor(t, rig))
		if err == nil || rep.Good {
			t.Fatalf("%s: a run with a check that is not whole was good: %v", name, err)
		}
		want := StatusNotBuilt
		if e == ErrPartial {
			want = StatusPartial
		}
		if rep.Results[5].Status != want || rep.Detail()["good"] != false || rep.Detail()["check_6"] != string(want) {
			t.Fatalf("%s: %+v", name, rep.Results[5])
		}
		if len(rep.Results) != 10 || rig.cleaned != 1 {
			t.Fatalf("%s: results %d cleaned %d", name, len(rep.Results), rig.cleaned)
		}
	}
}

// A failure of the chain stops the checks that trust it; a failure of the recovery stops the checks that look at the recovered database; the
// summary still runs and cleanup is done once, whatever happened.
func TestDependentChecksAreSkippedAndCleanupAlwaysRuns(t *testing.T) {
	rig := &fakeRig{answers: map[int]error{1: errors.New("chain broken")}}
	rep, err := Run(context.Background(), cfgFor(t, rig))
	if err == nil || rep.Good || len(rig.ran) != 1 || rig.cleaned != 1 {
		t.Fatalf("%v ran %v cleaned %d", err, rig.ran, rig.cleaned)
	}
	for _, r := range rep.Results[1:9] {
		if r.Status != StatusSkipped {
			t.Errorf("check %d is %s after a failed chain", r.N, r.Status)
		}
	}
	if rep.Results[9].Status != StatusOK {
		t.Errorf("the summary did not run")
	}

	rig = &fakeRig{answers: map[int]error{2: errors.New("no promotion")}}
	rep, _ = Run(context.Background(), cfgFor(t, rig))
	if len(rig.ran) != 2 || rep.Results[0].Status != StatusOK || rep.Results[1].Status != StatusFailed || rep.Results[2].Status != StatusSkipped {
		t.Fatalf("ran %v: %+v", rig.ran, rep.Results[:3])
	}
	// The text of a failure is not in the record: it can quote a path or an answer.
	b, _ := os.ReadFile(rep.File)
	if strings.Contains(string(b), "no promotion") {
		t.Fatal("the record holds the text of an error")
	}
}

// A cancelled context stops the checks that have not started, and cleanup still runs with a context that is not cancelled; a cleanup that
// fails makes the run fail even if every check held.
func TestCancelledAndCleanupFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	rig := &fakeRig{cancel: cancel, cancelAt: 2}
	rep, err := Run(ctx, cfgFor(t, rig))
	if err == nil || rep.Good || rig.cleaned != 1 || rep.Results[2].Status != StatusSkipped {
		t.Fatalf("%v cleaned %d %+v", err, rig.cleaned, rep.Results[2])
	}
	rig = &fakeRig{cleanErr: errors.New("volume busy")}
	rep, err = Run(context.Background(), cfgFor(t, rig))
	if err == nil || rep.Good {
		t.Fatalf("a failed cleanup left a good rehearsal: %v", err)
	}
}

// Two records of the same second are two files.
func TestTwoRecordsOfOneSecondDoNotOverwrite(t *testing.T) {
	c := cfgFor(t, &fakeRig{})
	fixed := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	c.Now = func() time.Time { return fixed }
	a, _ := Run(context.Background(), c)
	b, _ := Run(context.Background(), c)
	if a.File == b.File {
		t.Fatal("the second record overwrote the first")
	}
	if m, _ := filepath.Glob(filepath.Join(c.Ops, "rehearsals", "*.json")); len(m) != 2 {
		t.Fatalf("%v", m)
	}
}

// TestChecks8And9NeedTheirOwnDependencies (9.13 item 17): 8 needs 3, and 9 needs 3 and 5, besides the recovery. A failed 3 skips 8 and 9 but not 4 to 7; a
// failed 5 skips only 9. Mutation: the old single dependency (2) runs 8 and 9 after a failed 3 and fails the first half.
func TestChecks8And9NeedTheirOwnDependencies(t *testing.T) {
	rig := &fakeRig{answers: map[int]error{3: errors.New("migrate")}}
	rep, _ := Run(context.Background(), cfgFor(t, rig))
	want := map[int]Status{3: StatusFailed, 4: StatusOK, 5: StatusOK, 6: StatusOK, 7: StatusOK, 8: StatusSkipped, 9: StatusSkipped}
	for n, st := range want {
		if rep.Results[n-1].Status != st {
			t.Errorf("check %d is %s, want %s", n, rep.Results[n-1].Status, st)
		}
	}
	rig = &fakeRig{answers: map[int]error{5: errors.New("heads")}}
	rep, _ = Run(context.Background(), cfgFor(t, rig))
	if rep.Results[7].Status != StatusOK || rep.Results[8].Status != StatusSkipped {
		t.Errorf("a failed 5: 8 is %s and 9 is %s", rep.Results[7].Status, rep.Results[8].Status)
	}
}

// TestACheck9RunsAfterAPartialFirstHalfOf5 (JOIN-R2-1, J4): on a bare machine 5 is partial (the heads held, no live server to replay from) and 9 still runs,
// because its log restart and decode need no live facts. The record is not good. A failed or skipped 5 still skips 9. Mutation: the old rule (every
// dependency must be ok) skips 9 on every bare machine.
func TestACheck9RunsAfterAPartialFirstHalfOf5(t *testing.T) {
	rig := &fakeRig{answers: map[int]error{5: ErrPartial, 7: ErrPartial}}
	rep, err := Run(context.Background(), cfgFor(t, rig))
	if err == nil || rep.Good {
		t.Fatalf("a record with a partial check was good: %v", err)
	}
	if rep.Results[4].Status != StatusPartial || rep.Results[8].Status != StatusOK {
		t.Fatalf("5 is %s and 9 is %s", rep.Results[4].Status, rep.Results[8].Status)
	}
	// 8 needs 5 for nothing, and 9 still needs 3: a failed 3 skips it whatever 5 says.
	rig = &fakeRig{answers: map[int]error{5: ErrPartial, 3: errors.New("migrate")}}
	rep, _ = Run(context.Background(), cfgFor(t, rig))
	if rep.Results[8].Status != StatusSkipped {
		t.Errorf("9 is %s after a failed 3", rep.Results[8].Status)
	}
}
