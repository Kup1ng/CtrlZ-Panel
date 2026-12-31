package lint_test

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/facts"
	onetenant "github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/tenant"
	pgmigrations "github.com/Kup1ng/CtrlZ-Panel/migrations/postgres"
)

// restoreFloor is the oldest schema a restore script of the host tool can meet: migration 0178 creates schema_compat, and no release
// before it was in use (p7-admin-ops 10.5), so none older is the release of `restore full --release` or of a rehearsed archive.
const restoreFloor = 178

// The host tool stays the newest one under `restore full --release` and in a rehearsal of an older archive, while the schema is that
// release's (p7-admin-ops 9.6, 9.10). PostgreSQL resolves the tables and columns of a statement before it reads its WHERE, so a plain
// statement that names one the schema lacks ends the whole transaction: after step 3 of a restore nothing goes on and nothing goes back
// (J45-sec3-1). So a name newer than the floor stands in dynamic SQL, behind a test of its own.
//
// Mutations: the replay's write of admin_phone_changes, or of what the erasure row keeps, as a plain statement; the tenant restore's read
// of the kept facts as one.
func TestARestoreScriptNamesNothingNewerThanTheOldestReleaseOutsideExecute(t *testing.T) {
	newer := namesAbove(t, restoreFloor)
	// Without these the reading of the migrations has broken, and the loop below would pass over anything.
	for _, name := range []string{"admin_phone_changes", "analytics_log_cuts", "was_suspended", "held_endpoint_ids", "max_log_rows_per_day"} {
		if !newer[name] {
			t.Fatalf("%s was not read as newer than migration %d", name, restoreFloor)
		}
	}
	scripts := map[string]string{"replay.sql": facts.ReplaySQL()}
	tn := uuid.MustParse("00000000-0000-4000-8000-0000000000a1")
	for name, mode := range map[string]onetenant.Mode{
		"the tenant restore of a purged account": onetenant.ModeNew,
		"the tenant restore inside the window":   onetenant.ModeUndoWindow,
	} {
		script, err := onetenant.CopyScript(onetenant.Spec{Tenant: tn, Mode: mode, UndoErasure: true})
		if err != nil {
			t.Fatal(err)
		}
		scripts[name] = script
	}
	word := regexp.MustCompile(`[a-z_][a-z0-9_]*`)
	for name, script := range scripts {
		said := map[string]bool{}
		for _, w := range word.FindAllString(strings.ToLower(resolvedSQL(script)), -1) {
			if newer[w] && !said[w] {
				said[w] = true
				t.Errorf("%s names %s, newer than migration %d, outside an EXECUTE: a restore of an older release fails on it", name, w, restoreFloor)
			}
		}
	}
}

// namesAbove is every table that a migration above floor creates and every column it adds to a table.
func namesAbove(t *testing.T, floor int) map[string]bool {
	t.Helper()
	entries, err := pgmigrations.Migrations.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var (
		comment = regexp.MustCompile(`--[^\n]*`)
		table   = regexp.MustCompile(`(?i)CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?ctrlz\.(\w+)`)
		alter   = regexp.MustCompile(`(?i)ALTER\s+TABLE\s+(?:ONLY\s+)?ctrlz\.\w+\s[^;]*;`)
		column  = regexp.MustCompile(`(?i)ADD\s+COLUMN\s+(?:IF\s+NOT\s+EXISTS\s+)?(\w+)`)
	)
	names := map[string]bool{}
	for _, e := range entries {
		number, _, _ := strings.Cut(e.Name(), "_")
		v, err := strconv.Atoi(number)
		if err != nil {
			t.Fatalf("%s has no number", e.Name())
		}
		if v <= floor {
			continue
		}
		b, err := pgmigrations.Migrations.ReadFile(e.Name())
		if err != nil {
			t.Fatal(err)
		}
		text := comment.ReplaceAllString(string(b), "")
		for _, m := range table.FindAllStringSubmatch(text, -1) {
			names[strings.ToLower(m[1])] = true
		}
		for _, stmt := range alter.FindAllString(text, -1) {
			for _, m := range column.FindAllStringSubmatch(stmt, -1) {
				names[strings.ToLower(m[1])] = true
			}
		}
	}
	return names
}

// resolvedSQL is the part of a script whose names PostgreSQL looks up as it reads a statement: comments, string literals and the text of
// an EXECUTE are left out. The bodies of DO blocks and functions stay.
func resolvedSQL(s string) string {
	tagAt := regexp.MustCompile(`^\$[A-Za-z_]*\$`)
	var out strings.Builder
	for i := 0; i < len(s); {
		switch {
		case strings.HasPrefix(s[i:], "--"):
			n := strings.IndexByte(s[i:], '\n')
			if n < 0 {
				return out.String()
			}
			i += n
		case s[i] == '\'':
			// A doubled quote inside a literal reads as the end of one literal and the start of the next, which leaves out the same text.
			n := strings.IndexByte(s[i+1:], '\'')
			if n < 0 {
				return out.String()
			}
			i += n + 2
			out.WriteByte(' ')
		case s[i] == '$' && tagAt.MatchString(s[i:]):
			tag := tagAt.FindString(s[i:])
			i += len(tag)
			if strings.HasSuffix(strings.ToUpper(strings.TrimSpace(out.String())), "EXECUTE") {
				n := strings.Index(s[i:], tag)
				if n < 0 {
					return out.String()
				}
				i += n + len(tag)
			}
			out.WriteByte(' ')
		default:
			out.WriteByte(s[i])
			i++
		}
	}
	return out.String()
}

// The reader above decides what the rule sees, so it is held to a small script.
func TestResolvedSQLLeavesOutWhatIsNotResolved(t *testing.T) {
	in := "-- c1 isn't code\nSELECT 'c2 it''s', x1 FROM a1; DO $$ BEGIN IF x2 THEN EXECUTE $q$UPDATE c3 SET c4 = 'c5'$q$; END IF; y1(); END $$;"
	got := resolvedSQL(in)
	for _, w := range []string{"x1", "a1", "x2", "y1"} {
		if !strings.Contains(got, w) {
			t.Errorf("%s was left out of %q", w, got)
		}
	}
	for _, w := range []string{"c1", "c2", "c3", "c4", "c5"} {
		if strings.Contains(got, w) {
			t.Errorf("%s was kept in %q", w, got)
		}
	}
}
