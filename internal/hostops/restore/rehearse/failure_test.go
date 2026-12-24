package rehearse

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

// aRow stands for what psql prints about a row beside a failure. It must reach neither the record nor the terminal.
const aRow = "Failing row contains (+989120000001, argon2id$secret)"

// psqlOfCheck8 stands in for host-backup.sh: it answers each script of check 8 and fails the one that `fails` picks, after printing the marks
// that psql would have printed before it.
type psqlOfCheck8 struct {
	fails func(script string) bool
	at    string // the last mark printed before the failure
	dry   string // the report of the dry run
}

func (p psqlOfCheck8) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return p.RunStdin(ctx, nil, name, args...)
}

func (p psqlOfCheck8) RunStdin(_ context.Context, in io.Reader, _ string, args ...string) ([]byte, error) {
	if args[1] == "scratch-dump" {
		return nil, os.WriteFile(args[2], []byte("-- the staged rows\n"), 0o600)
	}
	var b []byte
	if in != nil {
		b, _ = io.ReadAll(in)
	}
	script := string(b)
	if p.fails(script) {
		return []byte("mark|tenants\nmark|" + p.at + "\n" + aRow + "\n"), &hostops.ExitError{Name: "sh", Code: 3}
	}
	switch {
	case strings.Contains(script, "'ck|tenants|'"):
		var out strings.Builder
		for _, id := range []string{"00000000-0000-4000-8000-0000000000a1", "00000000-0000-4000-8000-0000000000b2"} {
			out.WriteString("mark|users\nck|tenants|" + id + "|1|x\nck|users|" + id + "|1|y\n")
		}
		return []byte(out.String()), nil
	case strings.Contains(script, "SELECT 'tenant|'"):
		return []byte("erasure|1\ngateway|true\n"), nil
	case strings.HasSuffix(script, "ROLLBACK;\n"):
		return []byte(p.dry), nil
	}
	return nil, nil
}

// onlyCheck8 runs check 8 on the real rig and answers ok for the others, which need a recovered database.
type onlyCheck8 struct{ rig *RealRig }

func (o onlyCheck8) Check(ctx context.Context, n int) (map[string]int, error) {
	if n == 8 {
		return o.rig.Check(ctx, n)
	}
	return nil, nil
}
func (onlyCheck8) Cleanup(context.Context) error { return nil }

// TestAFailedCheck8SaysTheStepAndTheTable: a check 8 that does not hold names its step and, where the script marked it, the table, in the
// record and in the line of the terminal (int-45: the log said only "failed"). Nothing else that psql printed is in either. Catches: the
// reason dropped by Run; the mark not read from the output of a failed script; the step of the last call taken (Run drops the staging schema
// after a failure); a row of the database carried into the record.
func TestAFailedCheck8SaysTheStepAndTheTable(t *testing.T) {
	for _, c := range []struct {
		step, at string
		fails    func(string) bool
	}{
		{"restore_dry_run", "users", func(s string) bool { return strings.HasSuffix(s, "ROLLBACK;\n") }},
		{"restore_copy", "endpoints", func(s string) bool {
			return strings.HasSuffix(s, "COMMIT;\n") && strings.Contains(s, "pg_temp.put(")
		}},
		{"restore_preflight", "tenants", func(s string) bool { return strings.Contains(s, "SELECT 'tenant|'") }},
		{"restore_load", "users", func(s string) bool { return s == "-- the staged rows\n" }},
		{"erase", "ip_claims", func(s string) bool { return strings.Contains(s, "DELETE FROM ctrlz.tenants") }},
		{"checksum_before", "rules", func(s string) bool { return strings.Contains(s, "'ck|tenants|'") }},
		// Every script runs and the restore itself refuses (the dry run finds no row of the tenant): the step alone.
		{"restore", "", func(string) bool { return false }},
	} {
		t.Run(c.step, func(t *testing.T) {
			ops := t.TempDir()
			dry := "rep|tenants|1|0|1|0|ok\n"
			var at []string
			if c.at == "" {
				dry = ""
			} else {
				at = []string{c.at}
			}
			live := &restore.RealHost{Run: psqlOfCheck8{fails: c.fails, at: c.at, dry: dry}, Script: "/x/host-backup.sh", PGData: filepath.Join(t.TempDir(), "data"), PGUID: -1, Ops: ops}
			h := live.ForRehearsal()
			rig := onlyCheck8{&RealRig{Cfg: restore.Config{Host: h, Ops: ops}, Host: h}}
			rep, err := Run(context.Background(), Config{Rig: rig, Ops: ops, Now: time.Now, Release: "1.0.0"})
			if err == nil || rep.Good {
				t.Fatal("a check that did not hold left the run good")
			}
			got := rep.Results[7]
			if got.Status != StatusFailed || got.Step != c.step || !slices.Equal(got.At, at) {
				t.Fatalf("check 8: %s at step %q %v", got.Status, got.Step, got.At)
			}
			want := "check  8 tenant_restore           failed at step " + c.step
			if c.at != "" {
				want += " (" + c.at + ")"
			}
			if got.Line() != want {
				t.Errorf("the line:\n got %q\nwant %q", got.Line(), want)
			}
			b, err := os.ReadFile(rep.File)
			if err != nil {
				t.Fatal(err)
			}
			var back Report
			if err := json.Unmarshal(b, &back); err != nil || back.Results[7].Step != c.step || !slices.Equal(back.Results[7].At, at) {
				t.Errorf("the record lost the reason: %v\n%s", err, b)
			}
			if strings.Contains(string(b), "+989120000001") || strings.Contains(string(b), "argon2id") {
				t.Errorf("a row reached the record:\n%s", b)
			}
		})
	}
}

// A line with no reason is as it was: scripts/compose-restore-e2e.sh counts the lines of the checks that are ok by their shape.
func TestAnOKLineHoldsOnlyTheStatus(t *testing.T) {
	r := Result{N: 8, Name: Name(8), Status: StatusOK}
	if want := "check  8 tenant_restore           ok"; r.Line() != want {
		t.Errorf("got %q, want %q", r.Line(), want)
	}
}

// A record that a rehearsal wrote elsewhere is good only when no check says where it failed.
func TestParseRecordRefusesAnOKCheckThatNamesAStep(t *testing.T) {
	rep, err := Run(context.Background(), cfgFor(t, &fakeRig{}))
	if err != nil {
		t.Fatal(err)
	}
	for _, spoil := range []func(*Result){
		func(r *Result) { r.Step = "compare" },
		func(r *Result) { r.At = []string{"users"} },
	} {
		bad := rep
		bad.Results = slices.Clone(rep.Results)
		spoil(&bad.Results[7])
		b, err := json.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseRecord(b, time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)); err == nil {
			t.Errorf("accepted: %s", b)
		}
	}
}
