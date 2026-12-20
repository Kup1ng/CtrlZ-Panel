package rehearse

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

// scratchRunner answers the verbs of the scratch container by canned text and records every call, with the stdin of the psql ones.
type scratchRunner struct {
	calls   [][]string
	sql     []string
	counts  string // the answer of the count statement
	heads   string // the answer of the audit_log statement
	amcheck error
}

func (r *scratchRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return r.RunStdin(ctx, nil, name, args...)
}
func (r *scratchRunner) RunStdin(_ context.Context, in io.Reader, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, append([]string{name}, args...))
	if len(args) < 2 {
		return nil, nil
	}
	switch args[1] {
	case "scratch-amcheck":
		return nil, r.amcheck
	case "scratch-psql":
		b, _ := io.ReadAll(in)
		r.sql = append(r.sql, string(b))
		if strings.Contains(string(b), "audit_log WHERE id IN") {
			return []byte(r.heads), nil
		}
		return []byte(r.counts), nil
	}
	return nil, nil
}

func rigOf(t *testing.T, r *scratchRunner, lines []catalog.Line, base catalog.Line) *RealRig {
	t.Helper()
	live := &restore.RealHost{Run: r, Script: "/x/host-backup.sh", PGData: filepath.Join(t.TempDir(), "data"), PGUID: -1}
	h := live.ForRehearsal()
	return &RealRig{Cfg: restore.Config{Host: h}, Host: h, Plan: restore.Plan{Base: base}, Lines: lines}
}

func baseWith(c catalog.Counts) catalog.Line {
	return catalog.Line{N: 1, Kind: catalog.KindBase, Counts: &c}
}

// Check 4: a table that the base line counts and the scratch has no rows for fails, and the finding names the table and no value; a tool
// that finds a problem fails it too; both statements go to the rehearsal container and never to the tenant scratch.
func TestCheck4NeedsRowsWhereTheLineHasThem(t *testing.T) {
	counts := "admin_users|1\nplans|2\ntenants|3\nusers|4\naudit_log|5\n"
	r := &scratchRunner{counts: counts}
	rig := rigOf(t, r, nil, baseWith(catalog.Counts{AdminUsers: 1, Plans: 1, Tenants: 1, Users: 1, AuditLog: 1}))
	facts, err := rig.Check(context.Background(), 4)
	if err != nil || facts["users"] != 4 {
		t.Fatalf("%v %v", facts, err)
	}
	for _, c := range r.calls {
		if c[len(c)-1] != restore.RehearsalContainer {
			t.Errorf("a call did not name the rehearsal container: %v", c)
		}
	}
	r.counts = "admin_users|1\nplans|2\ntenants|3\nusers|0\naudit_log|5\n"
	if _, err := rig.Check(context.Background(), 4); err == nil || !strings.Contains(err.Error(), "users") {
		t.Fatalf("an empty users table passed: %v", err)
	}
	// A table the line does not count may be empty.
	rig = rigOf(t, r, nil, baseWith(catalog.Counts{AdminUsers: 1, Plans: 1, Tenants: 1, AuditLog: 1}))
	if _, err := rig.Check(context.Background(), 4); err != nil {
		t.Fatalf("a table with no count was judged: %v", err)
	}
	r.amcheck = errors.New("exit 2")
	if _, err := rig.Check(context.Background(), 4); err == nil {
		t.Fatal("pg_amcheck's finding was ignored")
	}
}

// Check 5 holds every head not later than the second, outside a named cut, and is partial even then: the replay half has no code.
func TestCheck5HeadsAreHeldOutsideACut(t *testing.T) {
	h := func(n int64, at string, id int64, hash string) catalog.Line {
		return catalog.Line{N: n, Kind: catalog.KindHead, Time: at, Head: &catalog.HeadInfo{AuditID: id, AuditHash: hash}}
	}
	lines := []catalog.Line{
		h(2, "2026-12-01T10:00:00Z", 10, strings.Repeat("a", 64)),
		h(3, "2026-12-01T10:15:00Z", 20, strings.Repeat("b", 64)),
		h(4, "2026-12-01T11:00:00Z", 30, strings.Repeat("c", 64)), // after the target
		{N: 5, Kind: catalog.KindRestore, Restore: &catalog.RestoreInfo{CutHeadID: 15}},
	}
	// Head 20 is beyond the cut head 15 of a restore line that came after it: it names an entry the restored chain does not have.
	r := &scratchRunner{heads: "10|" + strings.Repeat("a", 64) + "\n"}
	rig := rigOf(t, r, lines, catalog.Line{})
	rig.Target = mustTime(t, "2026-12-01T10:30:00Z")
	facts, err := rig.Check(context.Background(), 5)
	if !errors.Is(err, ErrPartial) || facts["heads"] != 1 || facts["mismatched"] != 0 {
		t.Fatalf("%v %v", facts, err)
	}
	r.heads = "10|" + strings.Repeat("f", 64) + "\n"
	if _, err := rig.Check(context.Background(), 5); err == nil || errors.Is(err, ErrPartial) {
		t.Fatalf("a different hash was accepted: %v", err)
	}
	r.heads = ""
	if _, err := rig.Check(context.Background(), 5); err == nil || errors.Is(err, ErrPartial) {
		t.Fatalf("a missing entry was accepted: %v", err)
	}
}

// A check that has no code answers "not built", whatever its number: here 7 on a rig without the ClickHouse seam, and a number that is no check.
func TestUnbuiltChecksSayTheyAreNotBuilt(t *testing.T) {
	rig := rigOf(t, &scratchRunner{}, nil, catalog.Line{})
	for _, n := range []int{7, 11} {
		if _, err := rig.Check(context.Background(), n); !errors.Is(err, ErrNotBuilt) {
			t.Errorf("check %d: %v", n, err)
		}
	}
}

// Cleanup tears the rehearsal down (the verb of host-rehearsal.sh) and stops the container of the rehearsal, which also removes its data directory and the
// feed, and never the tenant scratch.
func TestCleanupStopsTheRehearsalContainer(t *testing.T) {
	r := &scratchRunner{}
	rig := rigOf(t, r, nil, catalog.Line{})
	if err := rig.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	var teardown, stopped bool
	for _, c := range r.calls {
		teardown = teardown || (len(c) > 2 && c[2] == "teardown")
		stopped = stopped || (len(c) > 2 && c[2] == "scratch-stop" && c[len(c)-1] == restore.RehearsalContainer)
	}
	if !teardown || !stopped {
		t.Fatalf("teardown %v, scratch-stop of the rehearsal %v: %v", teardown, stopped, r.calls)
	}
}

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.Parse(catalog.TimeLayout, s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
