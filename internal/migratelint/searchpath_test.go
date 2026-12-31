package migratelint

import (
	"os"
	"path/filepath"
	"testing"
)

// A file that sets search_path to pg_catalog resolves no table by a bare name, so "REFERENCES tenants (id)" fails when it runs with
// relation "tenants" does not exist, and the panel does not come up. Only a server would otherwise say so: the compiled text matches
// its source, and the lint and the manifest read the text alone. Two macros of the generator write a bare reference (tid, actionset),
// so a new tenant table is where it happens.

// unqualifiedReferences returns the lines of the REFERENCES clauses that name a table without its schema while the last SET
// search_path of the file leaves ctrlz out of it.
func unqualifiedReferences(toks []token) []int {
	var out []int
	bare := false
	for _, s := range statements(toks) {
		t := s.toks
		if t[0].isWord("set") {
			i := 1
			if i < len(t) && t[i].isAnyWord("local", "session") {
				i++
			}
			if i < len(t) && t[i].isWord("search_path") {
				bare = true
				for _, v := range t[i+1:] {
					if (v.isName() || v.kind == tkString) && v.lower() == "ctrlz" {
						bare = false
					}
				}
			}
			continue
		}
		// REFERENCES is also the name of a privilege.
		if !bare || t[0].isAnyWord("grant", "revoke") {
			continue
		}
		for i := 0; i+1 < len(t); i++ {
			if t[i].isWord("references") && t[i+1].isName() && (i+2 >= len(t) || !t[i+2].isPunct(".")) {
				out = append(out, t[i].line)
			}
		}
	}
	return out
}

// Mutations: the check never turned on; a bare reference let through in a column or a table constraint; the search_path of one file
// held against a qualified name, or against a file whose path holds ctrlz.
func TestTheSearchPathCheckSeesABareReference(t *testing.T) {
	const (
		bare      = "SET LOCAL search_path = pg_catalog;\nCREATE TABLE ctrlz.t (\n  tenant_id uuid REFERENCES tenants (id),\n  FOREIGN KEY (a) REFERENCES users (id)\n);\n"
		qualified = "SET LOCAL search_path = pg_catalog;\nCREATE TABLE ctrlz.t (tenant_id uuid REFERENCES ctrlz.tenants (id));\nGRANT REFERENCES ON ctrlz.t TO x;\n"
		onPath    = "SET LOCAL search_path = ctrlz, pg_catalog;\nCREATE TABLE ctrlz.t (tenant_id uuid REFERENCES tenants (id));\n"
	)
	for src, want := range map[string]int{bare: 2, qualified: 0, onPath: 0} {
		toks, err := tokenize(src)
		if err != nil {
			t.Fatal(err)
		}
		if got := unqualifiedReferences(toks); len(got) != want {
			t.Errorf("%q: lines %v, want %d", src, got, want)
		}
	}
}

// Mutation: a migration that writes {{tid}} or {{actionset}} under search_path = pg_catalog.
func TestNoCompiledMigrationReferencesABareNameOutsideItsSearchPath(t *testing.T) {
	files, err := filepath.Glob("../../migrations/postgres/0*.sql")
	if err != nil || len(files) < 50 {
		t.Fatalf("found %d migrations: %v", len(files), err)
	}
	for _, f := range files {
		text, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		toks, err := tokenize(string(text))
		if err != nil {
			t.Fatalf("%s: %v", filepath.Base(f), err)
		}
		for _, line := range unqualifiedReferences(toks) {
			t.Errorf("%s:%d: REFERENCES a table without its schema while search_path leaves ctrlz out, so the statement fails when it runs",
				filepath.Base(f), line)
		}
	}
}
