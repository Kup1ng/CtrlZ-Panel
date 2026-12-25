package facts

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// A replay that the database stops has no way on by itself: after step 3 of a restore `abort` is refused and `--resume` replays the same
// facts into the same database. So the operator is told which rule it was. psql's own text is never carried (a message or a DETAIL can
// hold a whole row), so a failed replay is run once more inside a block that catches what stops it, keeps the code and the names of the
// schema alone, and rolls everything back.

// Refused is a replay that the database stopped at a rule of a table or of a guard. Running it again gives the same answer.
type Refused struct {
	// State is the SQLSTATE.
	State string
	// Table and Rule are the table and the constraint or unique index the error names, "" where it names none. Guard is the function
	// that raised it, for a guard trigger, which names no constraint.
	Table, Rule, Guard string
}

func (r *Refused) Error() string {
	var at []string
	if r.Table != "" {
		at = append(at, "table "+r.Table)
	}
	if r.Rule != "" {
		at = append(at, "rule "+r.Rule)
	}
	if r.Guard != "" {
		at = append(at, "guard "+r.Guard)
	}
	if len(at) == 0 {
		at = []string{"it names no table and no rule"}
	}
	return fmt.Sprintf("the database refused the replay: %s (SQLSTATE %s)", strings.Join(at, ", "), r.State)
}

// passing says that a SQLSTATE tells about the server or the session and not about the facts: a lost connection, a deadlock, a full disk,
// a lock that did not come, a database that is still read only. The same replay may go through later.
func passing(state string) bool {
	switch state[:2] {
	case "08", "40", "53", "55", "57", "58", "XX":
		return true
	}
	return state == "25006"
}

var (
	refusedState = regexp.MustCompile(`^[0-9A-Z]{5}$`)
	// refusedName is what a name of the schema looks like. Anything else is not a name, and is not carried.
	refusedName = regexp.MustCompile(`^[a-z0-9_]{0,63}$`)
)

// diagnosisSQL wraps replay.sql: %[1]s and %[2]s are quote tags that the replay does not contain and %[3]s is the replay. The inner block
// is a subtransaction, so the row of pg_temp.refusal survives what it rolled back; the script ends in ROLLBACK whatever happened.
// SET CONSTRAINTS makes the deferred ones speak inside the block, where the first run would have heard them at COMMIT. The function is the
// innermost frame of the context, and only one of the schema's own: the replay's pg_temp functions do not match.
const diagnosisSQL = `CREATE TEMP TABLE refusal (code text, tbl text, con text, fn text) ON COMMIT DROP;
DO %[1]s
DECLARE s text; t text; c text; x text;
BEGIN
  BEGIN
    EXECUTE %[2]s
%[3]s
%[2]s;
    SET CONSTRAINTS ALL IMMEDIATE;
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS s = RETURNED_SQLSTATE, t = TABLE_NAME, c = CONSTRAINT_NAME, x = PG_EXCEPTION_CONTEXT;
    INSERT INTO pg_temp.refusal VALUES (s, coalesce(t, ''), coalesce(c, ''), coalesce(substring(x from '^PL/pgSQL function (?:ctrlz\.)?([a-z0-9_]+)\('), ''));
  END;
END
%[1]s;
SELECT 'refusal|' || code || '|' || tbl || '|' || con || '|' || fn FROM pg_temp.refusal;
ROLLBACK;
`

// buildDiagnosis is the script that asks which rule stops the replay of f.
func buildDiagnosis(f *Facts, o Options) (string, error) {
	setup, err := buildSetup(f, o)
	if err != nil {
		return "", err
	}
	replay := ReplaySQL()
	outer, err := freeTag(replay)
	if err != nil {
		return "", err
	}
	inner, err := freeTag(replay + outer)
	if err != nil {
		return "", err
	}
	return setup + fmt.Sprintf(diagnosisSQL, outer, inner, replay), nil
}

// diagnose answers why the replay failed: a *Refused, or the bare SQLSTATE of a passing fault. It answers nil when it cannot tell (the
// run was cancelled, the database does not answer, the second run went through), and the first error then stands alone.
func diagnose(ctx context.Context, sc Scripter, f *Facts, o Options) error {
	if ctx.Err() != nil {
		return nil
	}
	script, err := buildDiagnosis(f, o)
	if err != nil {
		return nil
	}
	out, err := sc.RunScript(ctx, script)
	if err != nil {
		return nil
	}
	return parseRefusal(out)
}

// parseRefusal reads the one line the diagnosis prints.
func parseRefusal(out string) error {
	for _, line := range strings.Split(out, "\n") {
		parts := strings.Split(strings.TrimRight(line, "\r"), "|")
		if len(parts) != 5 || parts[0] != "refusal" || !refusedState.MatchString(parts[1]) {
			continue
		}
		if passing(parts[1]) {
			return errors.New("SQLSTATE " + parts[1])
		}
		r := &Refused{State: parts[1]}
		for i, dst := range []*string{&r.Table, &r.Rule, &r.Guard} {
			if refusedName.MatchString(parts[2+i]) {
				*dst = parts[2+i]
			}
		}
		return r
	}
	return nil
}
