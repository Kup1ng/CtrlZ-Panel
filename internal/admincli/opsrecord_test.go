package admincli_test

import (
	"strconv"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admincli"
)

const runID = "0193a000-0000-7000-8000-000000000002"

func runRecord(id, state, finished, detail string) string {
	fin := ""
	if finished != "" {
		fin = `,"finished_at":"` + finished + `"`
	}
	return `{"v":1,"run":{"id":"` + id + `","kind":"base","state":"` + state + `","started_at":"2026-12-01T10:00:00Z"` + fin + `,"version":"1.0.0","detail":` + detail + `}}`
}

// The host's report lands in ops_runs, once: a record sent again (the host keeps one in pending/ until the admin answers) is the same row,
// and a row that finished never goes back to running.
func TestOpsRecordWritesARunOnceAndAFinishedRunStaysFinished(t *testing.T) {
	r := newRig(t)
	r.stdin = runRecord(runID, "running", "", `{}`)
	if code := r.run("ops-record"); code != 0 {
		t.Fatalf("exit %d: %s", code, r.errb.String())
	}
	r.stdin = runRecord(runID, "ok", "2026-12-01T10:00:05Z", `{"size":1234}`)
	for i := 0; i < 2; i++ {
		if code := r.run("ops-record"); code != 0 {
			t.Fatalf("exit %d: %s", code, r.errb.String())
		}
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.ops_runs WHERE id = $1::uuid AND state = 'ok' AND (detail->>'size')::int = 1234 AND finished_at IS NOT NULL`, runID); n != 1 {
		t.Fatalf("%d rows", n)
	}
	// An older copy of the same run arrives late.
	r.stdin = runRecord(runID, "running", "", `{}`)
	if code := r.run("ops-record"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.ops_runs WHERE id = $1::uuid AND state = 'ok'`, runID); n != 1 {
		t.Fatal("a late copy changed a finished run")
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.ops_runs`); n != 1 {
		t.Fatalf("%d rows for one run", n)
	}
}

func TestOpsRecordKeepsOneStatusRowAndAgesItByTheDatabaseClock(t *testing.T) {
	r := newRig(t)
	st := func(free string) string {
		return `{"v":1,"status":{"at":"2020-01-01T00:00:00Z","initialised":true,"waiting":3,"free_bytes":` + free + `,"total_bytes":100}}`
	}
	for _, f := range []string{"10", "20"} {
		r.stdin = st(f)
		if code := r.run("ops-record"); code != 0 {
			t.Fatalf("exit %d: %s", code, r.errb.String())
		}
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.ops_status WHERE (detail->>'free_bytes')::int = 20`); n != 1 {
		t.Fatal("the row is not the newest")
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.ops_status`); n != 1 {
		t.Fatalf("%d status rows", n)
	}
	// The host's own `at` is only data: the table's `at` is the database's, so a host with a wrong clock cannot look fresh.
	if n := r.count(`SELECT count(*) FROM ctrlz.ops_status WHERE at > now() - interval '1 minute'`); n != 1 {
		t.Fatal("status.at is not the database clock")
	}
}

func TestOpsRecordRefusesWhatTheClosedShapeDoesNot(t *testing.T) {
	r := newRig(t)
	for name, in := range map[string]string{
		"an unknown field":      `{"v":1,"run":{"id":"` + runID + `","kind":"base","state":"ok","started_at":"2026-12-01T10:00:00Z","finished_at":"2026-12-01T10:00:05Z","path":"/x"}}`,
		"a kind off the list":   `{"v":1,"run":{"id":"` + runID + `","kind":"nuke","state":"ok","started_at":"2026-12-01T10:00:00Z","finished_at":"2026-12-01T10:00:05Z"}}`,
		"a nested detail":       runRecord(runID, "ok", "2026-12-01T10:00:05Z", `{"a":{"b":1}}`),
		"a detail with a path":  runRecord(runID, "ok", "2026-12-01T10:00:05Z", `{"file":"line\nbreak"}`),
		"both run and status":   `{"v":1,"status":{"at":"2026-12-01T10:00:00Z"},"run":{"id":"` + runID + `","kind":"base","state":"ok","started_at":"2026-12-01T10:00:00Z","finished_at":"2026-12-01T10:00:05Z"}}`,
		"text after the record": runRecord(runID, "ok", "2026-12-01T10:00:05Z", `{}`) + ` {}`,
		"not json":              `hello`,
		"an empty input":        ``,
	} {
		r.stdin = in
		if code := r.run("ops-record"); code == 0 {
			t.Errorf("%s: accepted", name)
		}
		if strings.Contains(r.errb.String(), runID) || strings.Contains(r.errb.String(), "/x") {
			t.Errorf("%s: the error repeats a value: %q", name, r.errb.String())
		}
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.ops_runs`) + r.count(`SELECT count(*) FROM ctrlz.ops_status`); n != 0 {
		t.Fatalf("%d rows written by refused records", n)
	}
	if code := r.run("ops-record", "extra"); code != admincli.ExitUsage {
		t.Fatalf("an argument: exit %d", code)
	}
}

// audit-verify: the chain alone cannot tell a rewrite from the original, so a signed head that the chain does not hold fails it, with its own
// exit code, and a head it does hold passes.
func TestAuditVerifyHoldsTheChainAgainstTheHostsHeads(t *testing.T) {
	r := newRig(t)
	for i := 0; i < 3; i++ {
		if code := r.run("audit-note", "key.rotated", "--domain", "admin_totp", "--key-number", "2"); code != 0 {
			t.Fatalf("audit-note: %d %s", code, r.errb.String())
		}
	}
	var id int64
	var h string
	r.env.Scan(t, `SELECT id, encode(entry_hash, 'hex') FROM ctrlz.audit_log ORDER BY id DESC LIMIT 1`, nil, &id, &h)
	good := `{"kind":"head","audit_id":` + strconv.FormatInt(id, 10) + `,"audit_hash":"` + h + `"}` + "\n"
	r.stdin = good
	if code := r.run("audit-verify"); code != 0 {
		t.Fatalf("a head the chain holds: exit %d: %s", code, r.errb.String())
	}
	r.stdin = `{"kind":"head","audit_id":` + strconv.FormatInt(id, 10) + `,"audit_hash":"` + strings.Repeat("0", 64) + `"}` + "\n"
	if code := r.run("audit-verify"); code != admincli.ExitAuditBroken {
		t.Fatalf("a head with another hash: exit %d, want %d", code, admincli.ExitAuditBroken)
	}
	r.stdin = `{"kind":"head","audit_id":` + strconv.FormatInt(id+5, 10) + `,"audit_hash":"` + h + `"}` + "\n"
	if code := r.run("audit-verify"); code != admincli.ExitAuditBroken {
		t.Fatalf("a head above the chain: exit %d", code)
	}
	// Input that does not parse is a failure of the call and not a verdict on the chain.
	r.stdin = `{"kind":"head","audit_id":"x"}`
	if code := r.run("audit-verify"); code == 0 || code == admincli.ExitAuditBroken {
		t.Fatalf("bad input: exit %d", code)
	}
}
