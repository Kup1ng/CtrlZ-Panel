package facts

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// These tests play the database. That PostgreSQL runs replay.sql inside the diagnosis block, gives these names for a real refusal and
// rolls everything back is for TestRestoreReplayNamesWhatRefusedIt in internal/store/catalogtest, which GitHub runs.

var errPsql = errors.New("the database script failed (3)")

// refusingDB fails every replay, and answers the diagnosis with out.
type refusingDB struct {
	out     string
	outErr  error
	scripts []string
}

func (d *refusingDB) RunScript(_ context.Context, script string) (string, error) {
	d.scripts = append(d.scripts, script)
	if len(d.scripts) == 1 {
		return "", errPsql
	}
	return d.out, d.outErr
}

func replayOf(t *testing.T, d *refusingDB) error {
	t.Helper()
	_, err := Replay(context.Background(), d, &Facts{}, Options{})
	if err == nil {
		t.Fatal("a failed replay gave no error")
	}
	if !errors.Is(err, errPsql) {
		t.Errorf("the first error is lost: %v", err)
	}
	return err
}

// A failed replay says which rule stopped it. Mutations: no second run; a second run that commits; a first run that is wrapped, so that
// a restore which would succeed runs inside the block.
func TestReplayNamesTheRuleThatRefused(t *testing.T) {
	d := &refusingDB{out: "refusal|23505|analytics_read_floors|analytics_read_floors_scope_uq|\r\n"}
	err := replayOf(t, d)
	var r *Refused
	if !errors.As(err, &r) || *r != (Refused{State: "23505", Table: "analytics_read_floors", Rule: "analytics_read_floors_scope_uq"}) {
		t.Fatalf("got %#v from %v", r, err)
	}
	for _, want := range []string{"table analytics_read_floors", "rule analytics_read_floors_scope_uq", "SQLSTATE 23505"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %q", want, err)
		}
	}
	if len(d.scripts) != 2 {
		t.Fatalf("%d scripts ran", len(d.scripts))
	}
	first, second := d.scripts[0], d.scripts[1]
	if !strings.HasSuffix(first, "COMMIT;\n") || strings.Contains(first, "EXCEPTION WHEN OTHERS THEN\n    GET STACKED") {
		t.Error("the replay itself is not the plain script that commits")
	}
	if !strings.HasPrefix(second, "BEGIN;\n") || !strings.HasSuffix(second, "\nROLLBACK;\n") || strings.Contains(second, "\nCOMMIT;") {
		t.Error("the diagnosis is not one transaction that is rolled back")
	}
	if !strings.Contains(second, ReplaySQL()) || !strings.Contains(second, "SET CONSTRAINTS ALL IMMEDIATE;") {
		t.Error("the diagnosis does not run the replay with the deferred constraints")
	}
}

// A guard trigger names no table and no constraint: its function is what there is.
func TestReplayNamesTheGuard(t *testing.T) {
	err := replayOf(t, &refusingDB{out: "refusal|P0001|||sms_counters_guard\n"})
	var r *Refused
	if !errors.As(err, &r) || r.Guard != "sms_counters_guard" || !strings.Contains(err.Error(), "guard sms_counters_guard") {
		t.Fatalf("got %v", err)
	}
}

// What cannot be told leaves the first error alone, and a fault of the server is not a refusal. Mutation: carrying what the line holds
// without looking at its form, so that text of a row reaches the error.
func TestReplayRefusalSaysNothingItCannotStandFor(t *testing.T) {
	for name, d := range map[string]*refusingDB{
		"the second run went through": {out: "rep|x|1|\n"},
		"the second run failed":       {out: "refusal|23505|users|users_phone_key|\n", outErr: errPsql},
		"a line of another shape":     {out: "refusal|23505|users\n"},
		"no code":                     {out: "refusal|+989120000000|users|users_phone_key|\n"},
		"a full disk":                 {out: "refusal|53100|||\n"},
		"a deadlock":                  {out: "refusal|40P01|||\n"},
		"a database still read only":  {out: "refusal|25006|||\n"},
	} {
		t.Run(name, func(t *testing.T) {
			err := replayOf(t, d)
			var r *Refused
			if errors.As(err, &r) {
				t.Errorf("called a refusal: %v", err)
			}
			if strings.Contains(err.Error(), "+98912") {
				t.Errorf("carried: %v", err)
			}
		})
	}
	err := replayOf(t, &refusingDB{out: "refusal|23514|Key (phone)=(+989120000000)|x y|'z'\n"})
	var r *Refused
	if !errors.As(err, &r) || *r != (Refused{State: "23514"}) || strings.Contains(err.Error(), "+98912") {
		t.Errorf("names that are no names: %v", err)
	}
}

// A run that was cancelled is not asked again.
func TestReplayCancelledIsNotDiagnosed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	d := &refusingDB{out: "refusal|23505|users|users_phone_key|\n"}
	cancel()
	if _, err := Replay(ctx, d, &Facts{}, Options{}); err == nil || len(d.scripts) != 1 {
		t.Fatalf("%d scripts, %v", len(d.scripts), err)
	}
}
