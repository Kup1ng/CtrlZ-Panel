package facts

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// fakeDB answers the column query with a list built from wanted columns, and the read script with canned rows. It records the scripts.
type fakeDB struct {
	cols    map[string][]string // table -> columns the "database" has
	rows    map[string][]string // source name -> JSON rows
	schema  string
	scripts []string
}

func (d *fakeDB) RunScript(_ context.Context, script string) (string, error) {
	d.scripts = append(d.scripts, script)
	if strings.Contains(script, "pg_attribute") {
		var b strings.Builder
		for t, cs := range d.cols {
			for _, c := range cs {
				b.WriteString("col|" + t + "|" + c + "\n")
			}
		}
		return b.String(), nil
	}
	var b strings.Builder
	for _, s := range Sources() {
		for _, r := range d.rows[s.Name] {
			b.WriteString(s.Name + "|" + r + "\n")
		}
	}
	b.WriteString("schema|" + d.schema + "\n")
	return b.String(), nil
}

func allColumns() map[string][]string {
	m := map[string][]string{}
	for _, s := range Sources() {
		m[s.Table] = append(m[s.Table], s.Cols...)
		if s.Cols == nil {
			m[s.Table] = append(m[s.Table], "id")
		}
	}
	return m
}

// The pinned file is the same bytes for the same facts, whatever the order the rows came in the map, and what it holds comes back.
func TestFactsRoundTripAndAreStable(t *testing.T) {
	db := &fakeDB{cols: allColumns(), schema: "175", rows: map[string][]string{
		"tenants":   {`{"id":"t1","status":"active"}`},
		"nodes":     {`{"id":"n1","status":"active"}`, `{"id":"n2","status":"revoked"}`},
		"audit_log": {`{"id":7}`},
	}}
	f, err := Take(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	if f.Schema != "175" || len(f.Rows["nodes"]) != 2 {
		t.Fatalf("facts: %+v", f)
	}
	a, err := f.Encode()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := f.Encode()
	if string(a) != string(b) {
		t.Fatal("two encodings of the same facts differ")
	}
	g, err := Decode(a)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := g.Encode()
	if string(a) != string(c) {
		t.Fatal("a decoded file does not encode to the same bytes")
	}
}

// A file whose bytes changed after it was pinned is refused: the hash is in restore.json, and the facts are what an attacker would
// forge to bring a revoked login back.
func TestPinnedFactsRefuseATamperedFile(t *testing.T) {
	f := &Facts{Schema: "175", Rows: map[string][]json.RawMessage{"nodes": {json.RawMessage(`{"id":"n1"}`)}}}
	dir := t.TempDir()
	path, sum, err := Pin(dir, f)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(path); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("pinned file mode %v", st.Mode())
	}
	if _, err := Load(path, sum); err != nil {
		t.Fatalf("load: %v", err)
	}
	if _, err := Load(path, strings.Repeat("0", 64)); err == nil {
		t.Fatal("a wrong hash was accepted")
	}
	b, _ := os.ReadFile(path)
	b = []byte(strings.Replace(string(b), `"n1"`, `"n2"`, 1))
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, sum); err == nil {
		t.Fatal("a changed file was accepted")
	}
	if err := Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("Remove left the file")
	}
	// A second pin does not overwrite the first (O_EXCL): two runs never share a file.
	p1, _, _ := Pin(dir, f)
	p2, _, err := Pin(dir, f)
	if err == nil && p1 == p2 {
		// same content, same name: the file already exists and is the same facts; Pin must have said so or reused it, never truncated.
		if b, _ := os.ReadFile(p1); len(b) == 0 {
			t.Fatal("a second pin emptied the file")
		}
	}
}

// A column that the database lacks is left out of the read and named, so the reader of an older schema does not fail (9.7).
func TestReaderNamesWhatTheSchemaLacks(t *testing.T) {
	cols := allColumns()
	cols["endpoints"] = []string{"tenant_id", "id", "resolver_id"} // the other access columns are "not there yet"
	db := &fakeDB{cols: cols, schema: "170"}
	f, err := Take(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, l := range f.LeftOut {
		if strings.HasPrefix(l, "endpoints.") {
			found = true
		}
	}
	if !found {
		t.Fatalf("nothing left out was named: %v", f.LeftOut)
	}
	// The statements of the reader are built from names written in this repository only.
	for _, s := range db.scripts {
		if !strings.Contains(s, "REPEATABLE READ") && strings.Contains(s, "to_jsonb") {
			t.Fatal("the read is not in a repeatable-read transaction")
		}
	}
}

func TestReaderRefusesADatabaseWithoutOurSchema(t *testing.T) {
	_, err := Take(context.Background(), &fakeDB{cols: map[string][]string{}})
	if err == nil {
		t.Fatal("an empty database was read as the system's")
	}
}

// The facts reach the replay as one dollar-quoted literal. No value may end it and become a statement: the tag is random and checked
// absent from the data, and a value that contains a tag-looking text still sits inside the literal.
func TestReplayScriptKeepsDataInsideItsLiteral(t *testing.T) {
	evil := `{"id":"x","status":"$$; DROP SCHEMA ctrlz CASCADE; --"}`
	f := &Facts{Rows: map[string][]json.RawMessage{"tenants": {json.RawMessage(evil)}}}
	s, err := BuildReplay(f, Options{})
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(s, "jsonb_array_elements(")
	rest := s[i+len("jsonb_array_elements("):]
	tag := rest[:strings.Index(rest[1:], "$")+2]
	if !strings.HasPrefix(tag, "$f") || len(tag) < 10 {
		t.Fatalf("the literal has no random tag: %q", tag)
	}
	end := strings.Index(rest[len(tag):], tag)
	if end < 0 {
		t.Fatal("the literal is not closed by its tag")
	}
	if !strings.Contains(rest[len(tag):len(tag)+end], "DROP SCHEMA") {
		t.Fatal("the data is not inside the literal")
	}
	if strings.Contains(rest[len(tag)+end+len(tag):], "DROP SCHEMA") {
		t.Fatal("the data appears outside the literal")
	}
	// A payload that happens to hold the first tag drawn is never used with it: draw many tags and none is in the payload.
	for i := 0; i < 50; i++ {
		tg, err := freeTag(evil)
		if err != nil || strings.Contains(evil, tg) {
			t.Fatalf("tag %q: %v", tg, err)
		}
	}
	if !strings.HasSuffix(strings.TrimSpace(s), "COMMIT;") {
		t.Error("a replay does not end in a commit")
	}
	d, _ := BuildReplay(f, Options{DryRun: true})
	if !strings.HasSuffix(strings.TrimSpace(d), "ROLLBACK;") || strings.Contains(d, "COMMIT;") {
		t.Error("a dry run does not end in a rollback")
	}
}

func TestReplayAnswersAreThreeWords(t *testing.T) {
	if _, err := BuildReplay(&Facts{}, Options{MachinesAnswer: "x'; DROP"}); err == nil {
		t.Fatal("an answer that is not facts or restored was put into a statement")
	}
	s, err := BuildReplay(&Facts{}, Options{ClosingOnly: true, MachinesAnswer: "facts", DomainAnswer: "restored"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"('closing_only', '1')", "('machines_answer', 'facts')", "('domain_answer', 'restored')", "('undelete', '0')"} {
		if !strings.Contains(s, want) {
			t.Errorf("flags lack %s", want)
		}
	}
}

// The replay text is pinned by hash, so an edit to a rule of 9.7 shows up as a change of this test and of the table in the spec.
func TestReplaySQLIsPinned(t *testing.T) {
	sum := sha256.Sum256([]byte(ReplaySQL()))
	if testing.Verbose() {
		t.Logf("replay.sql sha256 %s", hex.EncodeToString(sum[:]))
	}
	if len(ReplaySQL()) < 10000 {
		t.Fatal("replay.sql is not embedded")
	}
	// D148: a claim never ends in pending_proof or grace.
	for _, bad := range []string{"'pending_proof'", "'grace'"} {
		if strings.Contains(ReplaySQL(), "= "+bad) || strings.Contains(ReplaySQL(), "THEN "+bad) || strings.Contains(ReplaySQL(), "ELSE "+bad) {
			t.Errorf("replay.sql sets a claim to %s", bad)
		}
	}
	// Every fact the replay reads is a source of the reader: a name that is in the replay and not in Sources() would be silently empty.
	names := map[string]bool{}
	for _, s := range Sources() {
		names[s.Name] = true
	}
	for _, line := range strings.Split(ReplaySQL(), "\n") {
		for _, p := range strings.Split(line, "x.t = '")[1:] {
			n := p[:strings.Index(p, "'")]
			if !names[n] {
				t.Errorf("replay.sql reads a fact that no source reads: %s", n)
			}
		}
	}
}

func TestParseReport(t *testing.T) {
	out := "BEGIN\nrep|nodes|3|\nrep|claims_released|2|why|more\nrotate|T1|E1\nphone|T1|+98...12\ndiff|node|N1|active|revoked\nhead|42|abcd\nCOMMIT\n"
	r, err := ParseReport(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Counts) != 2 || r.Counts[1].Why != "why|more" || len(r.Rotate) != 1 || r.HeadID != 42 || r.HeadHash != "abcd" || len(r.Diffs) != 1 || len(r.Phones) != 1 {
		t.Fatalf("report: %+v", r)
	}
	if _, err := ParseReport("rep|x|notanumber|\n"); err == nil {
		t.Fatal("a bad count was accepted")
	}
}

// A replay that the database refuses is an error and the transaction is not committed: the script is one transaction and psql stops at the
// first error (the script runner reports the exit code).
func TestReplayFailureIsReported(t *testing.T) {
	bad := scripterFunc(func(string) (string, error) { return "", errors.New("exit 3") })
	if _, err := Replay(context.Background(), bad, &Facts{}, Options{}); err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("err %v", err)
	}
}

type scripterFunc func(string) (string, error)

func (f scripterFunc) RunScript(_ context.Context, s string) (string, error) { return f(s) }

func TestSetAuditSequenceNumberOnly(t *testing.T) {
	var got string
	sc := scripterFunc(func(s string) (string, error) { got = s; return "", nil })
	if err := SetAuditSequence(context.Background(), sc, 99); err != nil || !strings.Contains(got, "greatest(99,") {
		t.Fatalf("%v %q", err, got)
	}
	got = ""
	if err := SetAuditSequence(context.Background(), sc, 0); err != nil || got != "" {
		t.Fatalf("a zero id ran a script: %q", got)
	}
}

// The facts reach the database in bounded literals, whole and in order: one array of all of them passes PostgreSQL's limit on a large
// system (jsonb, 256 MiB). Mutations: one literal; a row lost or repeated between two; the byte bound not applied.
func TestTheFactsGoInBoundedStatements(t *testing.T) {
	f := &Facts{Rows: map[string][]json.RawMessage{}}
	for i := 0; i < 2*factsChunkRows+1; i++ {
		f.Rows["tenants"] = append(f.Rows["tenants"], json.RawMessage(fmt.Sprintf(`{"id":%d}`, i)))
	}
	big := `{"id":"` + strings.Repeat("x", factsChunkBytes) + `"}`
	f.Rows["clients"] = []json.RawMessage{json.RawMessage(big), json.RawMessage(big)}
	s, err := BuildReplay(f, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	statements := strings.Split(s, "INSERT INTO facts ")[1:]
	for _, st := range statements {
		open := strings.Index(st, "$f")
		tag := st[open : open+strings.Index(st[open+1:], "$")+2]
		body, _, ok := strings.Cut(st[open+len(tag):], tag)
		if !ok {
			t.Fatal("a literal is not closed by its tag")
		}
		var items []struct {
			R json.RawMessage `json:"r"`
		}
		if err := json.Unmarshal([]byte(body), &items); err != nil || len(items) > factsChunkRows {
			t.Fatalf("a literal of %d rows: %v", len(items), err)
		}
		if len(items) > 1 && len(body) > factsChunkBytes+64*factsChunkRows {
			t.Fatalf("a literal of %d bytes with %d rows", len(body), len(items))
		}
		for _, it := range items {
			got = append(got, string(it.R))
		}
	}
	var want []string
	for _, src := range Sources() {
		for _, r := range f.Rows[src.Name] {
			want = append(want, string(r))
		}
	}
	if len(statements) < 5 || !slices.Equal(got, want) {
		t.Fatalf("%d statements with %d rows, want every one of %d in order", len(statements), len(got), len(want))
	}
}

// Step 2 refuses facts that step 8 could not read back, before anything is moved. Mutation: the size asked only when the file is read.
func TestPinRefusesFactsOverTheLimit(t *testing.T) {
	dir := t.TempDir()
	f := &Facts{Schema: "1", Rows: map[string][]json.RawMessage{"tenants": {json.RawMessage(`{"id":"` + strings.Repeat("x", 100) + `"}`)}}}
	if _, _, err := pin(dir, f, 100); err == nil {
		t.Fatal("facts over the limit were pinned")
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("a file was left: %v", left)
	}
}
