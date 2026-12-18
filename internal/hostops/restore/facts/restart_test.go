package facts

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func rows(rs ...string) []json.RawMessage {
	var out []json.RawMessage
	for _, r := range rs {
		out = append(out, json.RawMessage(r))
	}
	return out
}

// TestTheFloorIsTheGreatestHeadAnyoneCouldHold (9.8): the log head of the newest database, a node's applied sequence and the catalog's head line each
// decide the floor when they are the greatest, and a node with no applied sequence (null) is no head.
func TestTheFloorIsTheGreatestHeadAnyoneCouldHold(t *testing.T) {
	f := &Facts{Rows: map[string][]json.RawMessage{
		"log_head": rows(`{"seq":500}`),
		"nodes":    rows(`{"id":"a","applied_seq":300}`, `{"id":"b","applied_seq":null}`, `{"id":"c"}`),
	}}
	for _, c := range []struct {
		name string
		f    *Facts
		cat  int64
		want uint64
	}{
		{"the log head", f, 100, 500},
		{"the catalog", f, 900, 900},
		{"a node ahead of the log head is not a head", &Facts{Rows: map[string][]json.RawMessage{"log_head": rows(`{"seq":10}`), "nodes": rows(`{"applied_seq":77}`)}}, 0, 10},
		{"no facts", nil, 42, 42},
		{"nothing at all", nil, 0, 0},
		{"facts with no row", &Facts{Rows: map[string][]json.RawMessage{}}, 0, 0},
	} {
		got, err := FloorOf(c.f, c.cat)
		if err != nil || got != c.want {
			t.Errorf("%s: floor %d (%v), want %d", c.name, got, err, c.want)
		}
	}
	if _, err := FloorOf(&Facts{Rows: map[string][]json.RawMessage{"log_head": rows(`{"seq":"x"}`)}}, 0); err == nil {
		t.Error("a log head that is not a number was accepted")
	}
	if n, err := NodesAhead(f, 400); err != nil || n != 0 {
		t.Errorf("nodes ahead of 400: %d %v", n, err)
	}
	if n, err := NodesAhead(f, 200); err != nil || n != 1 {
		t.Errorf("nodes ahead of 200: %d %v", n, err)
	}
	if _, err := NodesAhead(&Facts{Rows: map[string][]json.RawMessage{"nodes": rows(`{"applied_seq":"x"}`)}}, 0); err == nil {
		t.Error("an applied_seq that is not a number was accepted")
	}
}

// TestTheRestartScriptIsOneTransactionThatEmptiesTheLogAndNeverLowersTheFloor: the flag, the floor and the three tables are in one transaction, the floor is the
// greatest of the stored one, the restored tables' heads and the facts' number, and the flag is set before the log is emptied (the floor reads the log).
func TestTheRestartScriptIsOneTransactionThatEmptiesTheLogAndNeverLowersTheFloor(t *testing.T) {
	s := RestartScript(1234, "")
	if !strings.HasPrefix(s, "BEGIN;") || !strings.HasSuffix(strings.TrimSpace(s), "COMMIT;") {
		t.Fatalf("not one transaction: %s", s)
	}
	for _, want := range []string{"log_restart_wanted = true", "greatest(coalesce(head_floor, 0)", "max(seq) FROM ctrlz.config_log", "1234", "restored_to = restored_to",
		"DELETE FROM ctrlz.node_quarantine", "DELETE FROM ctrlz.config_snapshot", "DELETE FROM ctrlz.config_log"} {
		if !strings.Contains(s, want) {
			t.Errorf("the script lacks %q", want)
		}
	}
	if strings.Index(s, "UPDATE ctrlz.restore_state") > strings.Index(s, "DELETE FROM ctrlz.config_log") {
		t.Error("the log is emptied before the floor reads it")
	}
	if !strings.Contains(RestartScript(1, "2026-12-01 09:00:00.000000+00"), "restored_to = '2026-12-01 09:00:00.000000+00'::timestamptz") {
		t.Error("the time of a restore to a time is not written")
	}
}

// TestRestartLogRunsTheScriptAndRefusesABadTime: the time is parsed and written back in one form, so nothing typed reaches the statement.
func TestRestartLogRunsTheScriptAndRefusesABadTime(t *testing.T) {
	var got string
	sc := scripterFunc(func(s string) (string, error) { got = s; return "", nil })
	floor, err := RestartLog(context.Background(), sc, &Facts{Rows: map[string][]json.RawMessage{"log_head": rows(`{"seq":9}`)}}, 3, "2026-12-01T12:30:00+03:30")
	if err != nil || floor != 9 {
		t.Fatalf("floor %d: %v", floor, err)
	}
	if !strings.Contains(got, "'2026-12-01 09:00:00.000000+00'::timestamptz") || !strings.Contains(got, " 9") {
		t.Fatalf("script: %s", got)
	}
	got = ""
	if _, err := RestartLog(context.Background(), sc, nil, 0, "2026-12-01'; DROP TABLE x; --"); err == nil || got != "" {
		t.Fatalf("a text that is not a time reached the database: %v %q", err, got)
	}
	bad := scripterFunc(func(string) (string, error) { return "", context.DeadlineExceeded })
	if _, err := RestartLog(context.Background(), bad, nil, 0, ""); err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("a refused script: %v", err)
	}
}
