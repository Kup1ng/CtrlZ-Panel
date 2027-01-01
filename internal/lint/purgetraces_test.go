package lint_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 0211 writes worker_purge_tenant_traces out again to move its guard from 24 hours to ctrlz.account_grace() (dynamic SQL, which would
// have edited the live body in place, is refused in a migration). A body written out again silently takes back a repair of the earlier
// one that it does not carry, so the two texts are held together here.

const (
	tracesGraceMigration = "0211_p8_account_grace.sql"
	tracesFunctionHead   = "CREATE OR REPLACE FUNCTION ctrlz_fn.worker_purge_tenant_traces("
)

// tracesBody returns the definition of the function in one migration, from its CREATE line to the end of its goose statement, or "".
func tracesBody(text string) string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	from := strings.Index(text, tracesFunctionHead)
	if from < 0 {
		// 0136 made the function with a plain CREATE.
		from = strings.Index(text, strings.Replace(tracesFunctionHead, "OR REPLACE ", "", 1))
	}
	if from < 0 {
		return ""
	}
	to := strings.Index(text[from:], "-- +goose StatementEnd")
	if to < 0 {
		return ""
	}
	return text[from : from+to]
}

// tracesBodyProblem says why next is not previous with the one length replaced.
func tracesBodyProblem(previous, next string) string {
	const day = "interval '24 hours'"
	switch {
	case previous == "" || next == "":
		return "a definition of worker_purge_tenant_traces was not found"
	case strings.Count(previous, day) != 1:
		return "the earlier body does not hold its 24 hour guard exactly once"
	case strings.Replace(previous, day, "ctrlz.account_grace()", 1) != next:
		return "the body differs from the earlier one in more than the guard: carry the change of the earlier migration into " + tracesGraceMigration
	}
	return ""
}

func TestTheTracesPurgeOfTheGraceKeepsTheEarlierBody(t *testing.T) {
	// Glob returns the names in order, which is the order the migrations run in.
	files, err := filepath.Glob(filepath.Join(repoRoot(t), "migrations", "postgres", "0*.sql"))
	if err != nil {
		t.Fatal(err)
	}
	previous, next := "", ""
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		name, body := filepath.Base(p), tracesBody(string(b))
		if name == tracesGraceMigration {
			next = body
			break
		}
		if body != "" {
			previous = body
		}
	}
	// The head of 0136 has no "OR REPLACE"; the later ones do, so both sides of the comparison start alike.
	if p := tracesBodyProblem(previous, next); p != "" {
		t.Fatal(p)
	}
}

func TestTheTracesBodyRuleCanFail(t *testing.T) {
	const earlier = "a AND t.deleted_at < pg_catalog.now() - interval '24 hours' b"
	good := strings.Replace(earlier, "interval '24 hours'", "ctrlz.account_grace()", 1)
	if p := tracesBodyProblem(earlier, good); p != "" {
		t.Fatalf("the replaced body is refused: %s", p)
	}
	for name, c := range map[string]struct{ previous, next string }{
		"a repair of the earlier body is missing": {earlier + " AND repaired", good},
		"the guard was not moved":                 {earlier, earlier},
		"no guard in the earlier body":            {"a b", "a b"},
		"no definition":                           {earlier, ""},
	} {
		if tracesBodyProblem(c.previous, c.next) == "" {
			t.Errorf("%s is let through", name)
		}
	}
}
