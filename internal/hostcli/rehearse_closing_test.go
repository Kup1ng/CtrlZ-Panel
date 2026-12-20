package hostcli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/rehearse"
)

func reportOf(st map[int]rehearse.Status, why map[int]string) rehearse.Report {
	rep := rehearse.Report{Why: why}
	for n := 1; n <= 10; n++ {
		s := st[n]
		if s == "" {
			s = rehearse.StatusOK
		}
		rep.Results = append(rep.Results, rehearse.Result{N: n, Name: rehearse.Name(n), Status: s})
	}
	return rep
}

// JN1-3: the note that says the facts were replayed and the ClickHouse was restored is said only when checks 5 and 7 are ok; a partial or failed one says why in
// words and what to do, and that nothing is taken to the server.
// Mutation: printing bareMachineNote on every bare run prints the claim after a partial check 5.
func TestBareMachineClosingSaysWhyAndNeverClaimsAReplayThatDidNotHappen(t *testing.T) {
	for _, c := range []struct {
		name string
		st   map[int]rehearse.Status
		why  map[int]string
		want []string
		not  []string
	}{
		{"both ok", nil, nil, []string{bareMachineNote}, []string{"not good"}},
		{"older target", map[int]rehearse.Status{5: rehearse.StatusPartial}, map[int]string{5: rehearse.WhyOlder},
			[]string{"check 5 is partial", "36 days", "Rehearse without --to", "not good"}, []string{bareMachineNote}},
		{"cut", map[int]rehearse.Status{5: rehearse.StatusPartial}, map[int]string{5: rehearse.WhyCut},
			[]string{"cut away", "newest timeline"}, []string{bareMachineNote}},
		{"no rows", map[int]rehearse.Status{5: rehearse.StatusPartial}, map[int]string{5: rehearse.WhyNoRows},
			[]string{"no audit row"}, []string{bareMachineNote}},
		{"failed 5 and 7", map[int]rehearse.Status{5: rehearse.StatusFailed, 7: rehearse.StatusFailed}, nil,
			[]string{"check 5 did not hold", "check 7 did not hold", "not good"}, []string{bareMachineNote}},
		{"deduplicated ClickHouse set", map[int]rehearse.Status{7: rehearse.StatusPartial}, map[int]string{7: rehearse.WhyCHDedup},
			[]string{"check 7 is partial", "file deduplication", "CHECK TABLE", "backup run clickhouse", "not good"}, []string{bareMachineNote, "did not hold"}},
		{"skipped 7", map[int]rehearse.Status{7: rehearse.StatusSkipped}, nil,
			[]string{"check 7 did not run"}, []string{bareMachineNote}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var b bytes.Buffer
			bareMachineClosing(&b, reportOf(c.st, c.why))
			for _, w := range c.want {
				if !strings.Contains(b.String(), w) {
					t.Errorf("missing %q in %q", w, b.String())
				}
			}
			for _, w := range c.not {
				if strings.Contains(b.String(), w) {
					t.Errorf("unexpected %q in %q", w, b.String())
				}
			}
		})
	}
}

// JNS1-3: only an absent versions.json is a bare machine. One that cannot be read, or a release link with no panel version recorded, is a host that may be live.
// Mutation: treating every read error as "no panel" lets the damaged file through.
func TestAnUnreadableVersionsFileIsNotABareMachine(t *testing.T) {
	trustDir, opt := t.TempDir(), t.TempDir()
	if err := checkNotAnUnclearServer(trustDir, opt); err != nil {
		t.Fatalf("a machine with nothing installed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(trustDir, "versions.json"), []byte("{damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkNotAnUnclearServer(trustDir, opt); err == nil {
		t.Error("a damaged versions.json passed as a bare machine")
	}
	if err := os.WriteFile(filepath.Join(trustDir, "versions.json"), []byte(`{"panel":"26.12.0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkNotAnUnclearServer(trustDir, opt); err != nil {
		t.Errorf("a recorded panel: %v", err)
	}
	if err := os.Remove(filepath.Join(trustDir, "versions.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("releases", "26.12.0"), filepath.Join(opt, "current")); err != nil {
		t.Skipf("no symlink here: %v", err)
	}
	if err := checkNotAnUnclearServer(trustDir, opt); err == nil {
		t.Error("a release link with no panel version passed as a bare machine")
	}
}

// JN2-2: on the live server (--here) a partial check 5 says why too, with no bare-machine wording and no claim about a replay of a copy's WAL. A partial 5 is not a
// damaged copy, and without the words the operator cannot tell the two apart.
// Mutation: printing the line only when inst == "" leaves the live form with "check 5 partial" alone.
func TestLiveClosingSaysWhyCheck5IsNotOK(t *testing.T) {
	for _, c := range []struct {
		st   rehearse.Status
		why  string
		want []string
	}{
		{rehearse.StatusPartial, rehearse.WhyOlder, []string{"check 5 is partial", "36 days", "the facts of the live database hold", "Rehearse without --to"}},
		{rehearse.StatusPartial, rehearse.WhyCut, []string{"cut away", "newest timeline"}},
		{rehearse.StatusPartial, rehearse.WhyNoRows, []string{"no audit row", "the facts of the live database"}},
		{rehearse.StatusFailed, "", []string{"check 5 did not hold"}},
		{rehearse.StatusSkipped, "", []string{"check 5 did not run"}},
	} {
		line := check5Words(c.st, c.why, "the facts of the live database")
		for _, w := range c.want {
			if !strings.Contains(line, w) {
				t.Errorf("%s/%s: missing %q in %q", c.st, c.why, w, line)
			}
		}
		for _, bad := range []string{"bare machine", "this copy's WAL"} {
			if strings.Contains(line, bad) {
				t.Errorf("%s/%s: %q in %q", c.st, c.why, bad, line)
			}
		}
	}
}

// JN3-1: the answer of check 7 for a set written with file deduplication is partial with its reason, the facts stay, and any other error passes through unchanged.
// Mutation: returning the error as it is makes check 7 `failed`, which reads as a damaged set.
func TestCheck7MakesADeduplicatedSetPartialAndNothingElse(t *testing.T) {
	f, err := check7(map[string]int{"counts_5m": 7}, backup.ErrCHCountsLowerBound)
	if !errors.Is(err, rehearse.ErrPartial) || rehearse.Reason(err) != rehearse.WhyCHDedup || f["counts_5m"] != 7 {
		t.Fatalf("%v %v", f, err)
	}
	other := errors.New("the staged tables do not hold the rows of the zip: counts_5m")
	if _, err := check7(nil, other); err != other {
		t.Fatalf("%v", err)
	}
	if _, err := check7(map[string]int{}, nil); err != nil {
		t.Fatalf("%v", err)
	}
}

// JN4-2: on the live server check 7 stages into the live ClickHouse, so its failure line must not speak of a ClickHouse of its own; the bare machine keeps that wording.
// Mutation: one wording for both forms fails one of the two checks.
func TestCheck7WordsNamesTheClickHouseOfTheForm(t *testing.T) {
	live := check7Words(rehearse.StatusFailed, "", false)
	bare := check7Words(rehearse.StatusFailed, "", true)
	if strings.Contains(live, "of its own") || !strings.Contains(live, "live ClickHouse") {
		t.Errorf("live: %q", live)
	}
	if !strings.Contains(bare, "of its own") {
		t.Errorf("bare: %q", bare)
	}
}
