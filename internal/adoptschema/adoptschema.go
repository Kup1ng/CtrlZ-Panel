// Package adoptschema judges the dress rehearsal of `ctrlz adopt prepare` (p7-panel-convert 5.2): the live database, restored and
// migrated, beside an empty one migrated to the same version. It reads the text of `pg_dump --schema-only --create` and of
// `pg_dumpall --roles-only --no-role-passwords` of both and answers one question: do the database ctrlz and the roles of the live
// side differ from those of a clean install in any way but rights that were taken away. It sees nothing else of the data directory
// that the window copies: `check` refuses what `ALTER SYSTEM` wrote and databases of other names (db_foreign), and what was made
// inside `postgres` or `template1` is compared by nothing.
//
// Every difference is refused except one kind: a right on an object that the clean database gives a role and the live one does not.
// (The one way a restore prints the same CHECK differently is undone before the two are compared, regroup.go.) Anything that could give more than a clean install gives (a policy, a function body, a membership, a grant) would carry a hole in
// tenant isolation or in the audit log into the release layout, so there is no flag that accepts it.
package adoptschema

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
)

// Dump is what one database was dumped as.
type Dump struct {
	Schema, Roles string
}

// Diff is how the live database differs from the clean one.
type Diff struct {
	// Refused are the differences that no flag accepts, one line each.
	Refused []string
	// Lacking are the rights the live side lacks, sorted: role, object, column and right with " | " between them. A tab would not do: the
	// list goes from prepared.json into adopt.json, whose writer takes no control character (hostops.AdoptState).
	Lacking []string
}

// Hash names the list of lacking rights: it is what an operator hands back to accept exactly that list and no other.
func (d Diff) Hash() string { return hashLines(d.Lacking) }

func hashLines(lines []string) string {
	h := sha256.New()
	for _, l := range lines {
		h.Write([]byte(l))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// right is one privilege of one role on one object or one column of it.
type right struct {
	role, object, column, priv string
	option                     bool
}

func (r right) line() string {
	s := r.role + " | " + r.object + " | " + r.column + " | " + r.priv
	if r.option {
		s += " | WITH GRANT OPTION"
	}
	return s
}

// side is one dump, cut up: the rights its GRANT statements give, and every other statement with how often it stands there.
type side struct {
	statements map[string]int
	rights     map[right]bool
}

func read(d Dump) side {
	s := side{statements: map[string]int{}, rights: map[right]bool{}}
	for _, text := range []string{d.Schema, d.Roles} {
		for _, st := range statements(text) {
			rights, ok := splitGrant(st)
			if !ok {
				// A membership, a REVOKE, or a GRANT this package can not cut into rights: compared whole, so a difference is refused.
				s.statements[regroupChecks(st)]++
				continue
			}
			for _, r := range rights {
				s.rights[r] = true
			}
		}
	}
	return s
}

// head is the start of a statement, enough for a person to find it. A dump of the schema and of roles without passwords holds no
// secret, and no row.
func head(st string) string {
	line, rest, more := strings.Cut(st, "\n")
	if len(line) > 200 {
		line, more = line[:200], true
	}
	if more || rest != "" {
		line += " ..."
	}
	return line
}

// Compare judges the live dump against the clean one.
func Compare(live, clean Dump) Diff {
	l, c := read(live), read(clean)
	var d Diff
	for st, n := range l.statements {
		if n > c.statements[st] {
			d.Refused = append(d.Refused, "only in the live database: "+head(st))
		}
	}
	for st, n := range c.statements {
		if n > l.statements[st] {
			d.Refused = append(d.Refused, "only in a clean database: "+head(st))
		}
	}
	for r := range l.rights {
		if !c.rights[r] {
			d.Refused = append(d.Refused, "a right a clean database does not give: "+r.line())
		}
	}
	for r := range c.rights {
		switch {
		case l.rights[r]:
		case r.role == "PUBLIC" || r.option:
			d.Refused = append(d.Refused, "a right of PUBLIC or a grant option differs: "+r.line())
		default:
			d.Lacking = append(d.Lacking, r.line())
		}
	}
	slices.Sort(d.Refused)
	slices.Sort(d.Lacking)
	return d
}

// Hash names a whole schema: the same for two databases whose dumps hold the same statements and rights, in whatever order. The window
// compares the migrated copy with the rehearsal's by it (8 check 7).
func Hash(d Dump) string {
	s := read(d)
	var lines []string
	for st, n := range s.statements {
		lines = append(lines, "S "+strconv.Itoa(n)+" "+strconv.Itoa(len(st))+" "+st)
	}
	for r := range s.rights {
		lines = append(lines, "R "+r.line())
	}
	slices.Sort(lines)
	return hashLines(lines)
}
