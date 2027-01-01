package hostcli

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

func okDeps(live bool) PreflightDeps {
	return PreflightDeps{
		FreeBytes:    func(string) (uint64, error) { return 500 << 30, nil },
		MemAvailable: func() (uint64, error) { return 8 << 30, nil },
		MemTotal:     func() (uint64, error) { return 16 << 30, nil },
		LiveDatabase: func() bool { return live },
	}
}

func problemsText(p []string) string { return strings.Join(p, "\n") }

// TestPreflightRefusesAStaleStateWithoutTheFlag (9.6 step 1, 9.7, 13.4 item 3): the newest recoverable state 31 minutes older than the typed time is refused
// without --stale-facts and accepted with it, with and without --to (the state is the same: the facts come from the newest state and not from the target).
// Mutation: a limit of 32 minutes, or ignoring the flag, fails a row.
func TestPreflightRefusesAStaleStateWithoutTheFlag(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	end := now.Add(-3 * time.Hour) // the newest WAL of the window: no live database, so this is the newest state
	typed := func(behind time.Duration) time.Time { return end.Add(behind) }
	plan := func(target bool) restore.Plan {
		p := restore.Plan{Newest: end, To: end, Base: catalog.Line{N: 3, Size: 1 << 20}}
		if target {
			p.Target = end.Add(-time.Hour)
		}
		return p
	}
	for _, target := range []bool{false, true} {
		if pr := preflightProblems(plan(target), okDeps(false), now, typed(31*time.Minute), false); !strings.Contains(problemsText(pr), "stale") {
			t.Errorf("target=%v: 31 minutes without the flag: %v", target, pr)
		}
		if pr := preflightProblems(plan(target), okDeps(false), now, typed(31*time.Minute), true); len(pr) != 0 {
			t.Errorf("target=%v: 31 minutes with the flag: %v", target, pr)
		}
		if pr := preflightProblems(plan(target), okDeps(false), now, typed(30*time.Minute), false); len(pr) != 0 {
			t.Errorf("target=%v: exactly 30 minutes: %v", target, pr)
		}
	}
	// A live database is the newest state: its facts are as of now.
	if pr := preflightProblems(plan(false), okDeps(true), now, now.Add(-time.Minute), false); len(pr) != 0 {
		t.Errorf("a live server typed a minute ago: %v", pr)
	}
	// Nothing typed, and a time in the future, each stop the run.
	if pr := preflightProblems(plan(false), okDeps(true), now, time.Time{}, false); !strings.Contains(problemsText(pr), "--last-worked") {
		t.Errorf("no typed time: %v", pr)
	}
	if pr := preflightProblems(plan(false), okDeps(true), now, now.Add(time.Hour), false); !strings.Contains(problemsText(pr), "future") {
		t.Errorf("a typed time in the future: %v", pr)
	}
}

// TestPreflightRefusesTooLittleDiskOrMemory: each refuses before restore.json is written. A clock behind the newest line is no refusal: it
// is part of what the operator types back (restore_window_test.go). Mutation: dropping a rule fails its row.
func TestPreflightRefusesTooLittleDiskOrMemory(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	p := restore.Plan{Newest: now.Add(-time.Hour), To: now.Add(-time.Hour), Base: catalog.Line{N: 3, Size: 4 << 30}}
	typed := now.Add(-time.Hour)
	if pr := preflightProblems(p, okDeps(true), now, typed, false); len(pr) != 0 {
		t.Fatalf("a good machine: %v", pr)
	}
	late := p
	late.Newest = now.Add(time.Minute)
	if pr := preflightProblems(late, okDeps(true), now, typed, false); len(pr) != 0 {
		t.Errorf("a line dated after the clock refused the restore: %v", pr)
	}
	small := okDeps(true)
	small.FreeBytes = func(string) (uint64, error) { return 10 << 30, nil } // 4 GiB base: 5x, twice (tar and tree), plus 1 GiB is 41
	if pr := preflightProblems(p, small, now, typed, false); !strings.Contains(problemsText(pr), "disk") {
		t.Errorf("a disk that is too small: %v", pr)
	}
	// R6-2: step 4 holds the plain tar and the extracted tree together, so a disk with between one and two copies free is refused. 30 GiB is above one copy
	// (4 GiB * 5 + 1 = 21) and under two (41). Mutation: counting the extracted base once passes it and the disk fills in step 4, after the old data moved.
	between := okDeps(true)
	between.FreeBytes = func(string) (uint64, error) { return 30 << 30, nil }
	if pr := preflightProblems(p, between, now, typed, false); !strings.Contains(problemsText(pr), "disk") {
		t.Errorf("a disk between one and two copies of the base: %v", pr)
	}
	enough := okDeps(true)
	enough.FreeBytes = func(string) (uint64, error) { return 41 << 30, nil }
	if pr := preflightProblems(p, enough, now, typed, false); len(pr) != 0 {
		t.Errorf("a disk with the tar and the tree and the growth: %v", pr)
	}
	broken := okDeps(true)
	broken.FreeBytes = func(string) (uint64, error) { return 0, errors.New("x") }
	if pr := preflightProblems(p, broken, now, typed, false); !strings.Contains(problemsText(pr), "could not be measured") {
		t.Errorf("an unmeasurable disk passed: %v", pr)
	}
}

func TestRestoreFullTakesLastWorked(t *testing.T) {
	e, _ := restoreEnv(t)
	rf, code := parseRestoreFull(e, []string{"--last-worked", "2026-12-01T10:00:00Z"})
	if rf == nil || code != 0 || rf.lastWorked.IsZero() {
		t.Fatalf("%+v %d", rf, code)
	}
	if rf, code := parseRestoreFull(e, []string{"--last-worked", "yesterday"}); rf != nil || code != ExitUsage {
		t.Errorf("a bad time: %v %d", rf, code)
	}
}

func TestRestoreSummaryNamesWhatAPersonMustDo(t *testing.T) {
	var out strings.Builder
	printRestoreSummary(Env{Stdout: &out}, restore.State{Rotate: []string{"a b", "c d"}, KeyLines: 2})
	for _, want := range []string{"2 Endpoints", "rotate-endpoint", "2 key lines", "`sudo ctrlz rekey DOMAIN`", "restore phone", "restore cleanup", "replay:", "domain-apply.sh --certs-only"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the summary lacks %q: %s", want, out.String())
		}
	}
	out.Reset()
	printRestoreSummary(Env{Stdout: &out}, restore.State{})
	if strings.Contains(out.String(), "Endpoints came back") || strings.Contains(out.String(), "key lines were") {
		t.Errorf("a clean restore lists work it does not have: %s", out.String())
	}
}

// An archive that ends in a date later than this server's clock says nothing about how old its facts are: without a live database the
// run asks for --stale-facts, which releases the claims (T407-backup-C2). A live database is the newest state whatever the archive says.
// Mutation: the age of the state worked out from that date, which is negative and so never stale.
func TestPreflightDoesNotTrustAnArchiveDatedAhead(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ahead := now.Add(48 * time.Hour)
	p := restore.Plan{Newest: ahead, To: ahead, Base: catalog.Line{N: 3, Size: 1 << 20}}
	typed := now.Add(-time.Hour)
	if pr := preflightProblems(p, okDeps(false), now, typed, false); !strings.Contains(problemsText(pr), "cannot be trusted") || !strings.Contains(problemsText(pr), "--stale-facts") {
		t.Errorf("without the flag: %v", pr)
	}
	if pr := preflightProblems(p, okDeps(false), now, typed, true); len(pr) != 0 {
		t.Errorf("with the flag: %v", pr)
	}
	if pr := preflightProblems(p, okDeps(true), now, typed, false); len(pr) != 0 {
		t.Errorf("a live database: %v", pr)
	}
}
