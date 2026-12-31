package adoptschema

import (
	"fmt"
	"slices"
	"testing"
)

// checked is the small dump with one more table that holds the CHECK expression expr, as pg_dump writes a constraint of a table.
func checked(expr string) Dump {
	d := clean()
	d.Schema += "CREATE TABLE ctrlz.checked (\n    names text[] NOT NULL,\n    city text,\n    CONSTRAINT checked_form CHECK (" + expr + ")\n);\n"
	return d
}

// The two texts of one CHECK: as the migrations leave it and as a restore of that prints it (a BETWEEN that is the first operand of an
// AND), at the top of the expression and below an OR. A string holds the same shape and stays as it is. Mutations: comparing the
// statements as they are refuses the pair; normalising in Compare and not in Hash leaves the window's check 7 refusing it.
func TestCompareTakesTheRegroupingOfARestore(t *testing.T) {
	for name, c := range map[string]struct{ made, restored string }{
		"at the top": {
			`((((cardinality(names) >= 1) AND (cardinality(names) <= 8)) AND (array_position(names, ''::text) IS NULL)))`,
			`(((cardinality(names) >= 1) AND (cardinality(names) <= 8) AND (array_position(names, ''::text) IS NULL)))`,
		},
		"below an OR": {
			`(((city IS NULL) OR (((char_length(city) >= 1) AND (char_length(city) <= 64)) AND (city !~ '((a) AND (b)) AND )'::text))))`,
			`(((city IS NULL) OR ((char_length(city) >= 1) AND (char_length(city) <= 64) AND (city !~ '((a) AND (b)) AND )'::text))))`,
		},
		"twice in one chain": {
			`(((((a >= 1) AND (a <= 2)) AND (b)) AND (c)))`,
			`(((a >= 1) AND (a <= 2) AND (b) AND (c)))`,
		},
	} {
		made, restored := checked(c.made), checked(c.restored)
		for _, sides := range [][2]Dump{{restored, made}, {made, restored}} {
			if d := Compare(sides[0], sides[1]); len(d.Refused) != 0 || len(d.Lacking) != 0 {
				t.Errorf("%s: refused %q, lacking %q", name, d.Refused, d.Lacking)
			}
		}
		if Hash(made) != Hash(restored) {
			t.Errorf("%s: the two have different hashes", name)
		}
	}
}

// Differences of the same kind that a restore does not make, or that change what a row may hold. Mutations: dropping every inner
// parenthesis, flattening an OR or a right operand, or rewriting statements that are no table.
func TestCompareStillRefusesAnotherGrouping(t *testing.T) {
	refusedBoth := func(t *testing.T, name string, live, want Dump) {
		t.Helper()
		d := Compare(live, want)
		if !slices.Contains(d.Refused, "only in the live database: CREATE TABLE ctrlz.checked ( ...") ||
			!slices.Contains(d.Refused, "only in a clean database: CREATE TABLE ctrlz.checked ( ...") {
			t.Errorf("%s: refused %q", name, d.Refused)
		}
		if Hash(live) == Hash(want) {
			t.Errorf("%s: the two have one hash", name)
		}
	}
	const made = `((((a >= 1) AND (a <= 8)) AND (b)))`
	for name, c := range map[string]struct{ clean, live string }{
		"another bound":                    {made, `(((a >= 1) AND (a <= 9) AND (b)))`},
		"a lost operand":                   {made, `(((a >= 1) AND (b)))`},
		"an OR where an AND stood":         {made, `(((a >= 1) OR (a <= 8) AND (b)))`},
		"an OR group opened before an AND": {`(((a) OR (b)) AND (c))`, `((a) OR (b) AND (c))`},
		"an AND group opened before an OR": {`(((a) AND (b)) OR (c))`, `((a) AND (b) OR (c))`},
		"an AND inside NOT":                {`((NOT ((a) AND (b))) AND (c))`, `((NOT (a) AND (b)) AND (c))`},
		"a right operand, not a restore's": {`((c) AND ((a) AND (b)))`, `((c) AND (a) AND (b))`},
		"an OR chain":                      {`((((a) OR (b)) OR (c)))`, `(((a) OR (b) OR (c)))`},
		"the same shape inside a string":   {`((city <> '((a) AND (b)) AND (c)'::text))`, `((city <> '(a) AND (b) AND (c)'::text))`},
		"the same shape inside a call":     {`((f(((a) AND (b))) AND (c)))`, `((f((a) AND (b)) AND (c)))`},
	} {
		refusedBoth(t, name, checked(c.live), checked(c.clean))
	}

	// Outside the CHECK of a table the same regrouping is a difference: a policy, and the default of a column.
	const nested, flat = `(((a) AND (b)) AND (c))`, `((a) AND (b) AND (c))`
	for name, shape := range map[string]string{
		"a policy":  "CREATE POLICY p ON ctrlz.users USING (%s);\n",
		"a default": "CREATE TABLE ctrlz.d (\n    x boolean DEFAULT %s\n);\n",
		"a view":    "CREATE VIEW ctrlz.v AS SELECT 1 WHERE %s;\n",
	} {
		live, want := clean(), clean()
		live.Schema += fmt.Sprintf(shape, flat)
		want.Schema += fmt.Sprintf(shape, nested)
		if d := Compare(live, want); len(d.Refused) != 2 {
			t.Errorf("%s: refused %q", name, d.Refused)
		}
	}
}
