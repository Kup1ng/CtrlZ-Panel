package adoptschema

import (
	"io/fs"
	"slices"
	"strings"
	"testing"

	pgmigrations "github.com/Kup1ng/CtrlZ-Panel/migrations/postgres"
)

// cleanSchema is a small dump in the shapes pg_dump writes.
const cleanSchema = `--
-- PostgreSQL database dump
--

\restrict 1111aaaa

SET client_encoding = 'UTF8';
CREATE DATABASE ctrlz WITH TEMPLATE = template0 ENCODING = 'UTF8';
\connect ctrlz
\restrict 2222bbbb
CREATE SCHEMA ctrlz;

--
-- Name: f(uuid); Type: FUNCTION
--

CREATE FUNCTION ctrlz.f(p uuid) RETURNS boolean
    LANGUAGE sql SECURITY DEFINER
    AS $_$ SELECT p IS NOT NULL; -- GRANT SELECT ON TABLE ctrlz.users TO ctrlz_admin;
$_$;

CREATE TABLE ctrlz.tenants (
    id uuid NOT NULL,
    "name" text DEFAULT 'a;b'::text
);

CREATE POLICY tenant_isolation ON ctrlz.users USING ((tenant_id = ctrlz.current_tenant()));
ALTER TABLE ctrlz.users FORCE ROW LEVEL SECURITY;
REVOKE ALL ON FUNCTION ctrlz.f(p uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION ctrlz.f(p uuid) TO ctrlz_tenant;
GRANT USAGE ON SCHEMA ctrlz TO ctrlz_admin;
GRANT SELECT,INSERT ON TABLE ctrlz.bundle_requests TO ctrlz_admin;
GRANT SELECT,INSERT ON TABLE ctrlz.bundle_uploads TO ctrlz_admin;
GRANT SELECT,UPDATE ON TABLE ctrlz.update_status TO ctrlz_admin;
GRANT SELECT(id,"name"),UPDATE("name") ON TABLE ctrlz.tenants TO ctrlz_tenant;
GRANT CONNECT ON DATABASE ctrlz TO ctrlz_tenant;

\unrestrict 2222bbbb
`

const cleanRoles = `--
-- PostgreSQL database cluster dump
--
\restrict 3333cccc
CREATE ROLE ctrlz_admin;
ALTER ROLE ctrlz_admin WITH NOSUPERUSER NOBYPASSRLS LOGIN CONNECTION LIMIT 8;
CREATE ROLE ctrlz_tenant;
ALTER ROLE ctrlz_tenant WITH NOSUPERUSER NOBYPASSRLS LOGIN CONNECTION LIMIT 20;
\unrestrict 3333cccc
`

func clean() Dump { return Dump{Schema: cleanSchema, Roles: cleanRoles} }

func edit(t *testing.T, s, old, new string) string {
	t.Helper()
	if !strings.Contains(s, old) {
		t.Fatalf("the dump does not hold %q", old)
	}
	return strings.Replace(s, old, new, 1)
}

// The same database dumped twice: another \restrict token, another order of the statements and of the privileges in a line, GRANT ALL
// written out, and other comments. Mutations: comparing the text, or not dropping \restrict, refuses this.
func TestCompareTheSameSchemaWrittenAnotherWay(t *testing.T) {
	live := clean()
	live.Schema = edit(t, live.Schema, `\restrict 1111aaaa`, `\restrict 9999zzzz`)
	live.Schema = edit(t, live.Schema, "-- PostgreSQL database dump", "-- dumped elsewhere")
	live.Schema = edit(t, live.Schema, "GRANT SELECT,INSERT ON TABLE ctrlz.bundle_requests TO ctrlz_admin;\n", "")
	live.Schema += "GRANT INSERT ON TABLE ctrlz.bundle_requests TO ctrlz_admin;\nGRANT SELECT ON TABLE ctrlz.bundle_requests TO ctrlz_admin;\n"
	live.Schema = edit(t, live.Schema, "GRANT USAGE ON SCHEMA ctrlz TO ctrlz_admin;\n", "")
	live.Schema = "GRANT USAGE ON SCHEMA ctrlz TO ctrlz_admin;\n" + live.Schema
	live.Schema = edit(t, live.Schema, "GRANT ALL ON FUNCTION", "GRANT EXECUTE ON FUNCTION")
	d := Compare(live, clean())
	if len(d.Refused) != 0 || len(d.Lacking) != 0 {
		t.Errorf("refused %q, lacking %q", d.Refused, d.Lacking)
	}
	if Hash(live) != Hash(clean()) {
		t.Error("two writings of one schema have two hashes")
	}
}

// The hold of D109 on the live panel: rights taken from ctrlz_admin. They are listed and hashed, not refused. Mutations: refusing
// every difference, or accepting one in the other direction, fails here or in the next test.
func TestCompareListsTheRightsTheLiveSideLacks(t *testing.T) {
	live := clean()
	live.Schema = edit(t, live.Schema, "GRANT SELECT,INSERT ON TABLE ctrlz.bundle_requests", "GRANT SELECT ON TABLE ctrlz.bundle_requests")
	live.Schema = edit(t, live.Schema, "GRANT SELECT,INSERT ON TABLE ctrlz.bundle_uploads", "GRANT SELECT ON TABLE ctrlz.bundle_uploads")
	live.Schema = edit(t, live.Schema, "GRANT SELECT,UPDATE ON TABLE ctrlz.update_status", "GRANT SELECT ON TABLE ctrlz.update_status")
	d := Compare(live, clean())
	want := []string{
		"ctrlz_admin | TABLE ctrlz.bundle_requests |  | INSERT",
		"ctrlz_admin | TABLE ctrlz.bundle_uploads |  | INSERT",
		"ctrlz_admin | TABLE ctrlz.update_status |  | UPDATE",
	}
	if len(d.Refused) != 0 || !slices.Equal(d.Lacking, want) {
		t.Fatalf("refused %q, lacking %q", d.Refused, d.Lacking)
	}
	other := Diff{Lacking: want[:2]}
	if len(d.Hash()) != 64 || d.Hash() == other.Hash() || d.Hash() != (Diff{Lacking: want}).Hash() {
		t.Errorf("the hash %q does not name the list", d.Hash())
	}
	// The window compares the migrated copy with the rehearsal's: the accepted drift is part of the hash.
	if Hash(live) == Hash(clean()) {
		t.Error("a lacking right leaves the hash of the schema as it was")
	}
}

// What a live database may never bring into the release layout. Each case is one planted change, and names the mutation it catches by
// being the only difference: a comparer that ignores that kind of statement lets it through.
func TestCompareRefuses(t *testing.T) {
	cases := []struct {
		name  string
		plant func(t *testing.T, d *Dump)
		want  string
	}{
		{"a planted policy", func(_ *testing.T, d *Dump) {
			d.Schema += "CREATE POLICY open ON ctrlz.users USING (true);\n"
		}, "CREATE POLICY open"},
		{"a policy gone", func(t *testing.T, d *Dump) {
			d.Schema = edit(t, d.Schema, "CREATE POLICY tenant_isolation ON ctrlz.users USING ((tenant_id = ctrlz.current_tenant()));\n", "")
		}, "only in a clean database: CREATE POLICY tenant_isolation"},
		{"a function body", func(t *testing.T, d *Dump) {
			d.Schema = edit(t, d.Schema, "SELECT p IS NOT NULL;", "SELECT true;")
		}, "CREATE FUNCTION ctrlz.f"},
		{"a planted function", func(_ *testing.T, d *Dump) {
			d.Schema += "CREATE FUNCTION ctrlz.g() RETURNS integer\n    LANGUAGE sql\n    AS $$ SELECT 1; $$;\n"
		}, "CREATE FUNCTION ctrlz.g"},
		{"row security no longer forced", func(t *testing.T, d *Dump) {
			d.Schema = edit(t, d.Schema, "ALTER TABLE ctrlz.users FORCE ROW LEVEL SECURITY;\n", "")
		}, "FORCE ROW LEVEL SECURITY"},
		{"a membership", func(_ *testing.T, d *Dump) {
			d.Roles += "GRANT ctrlz_tenant TO ctrlz_admin WITH INHERIT TRUE GRANTED BY postgres;\n"
		}, "GRANT ctrlz_tenant TO ctrlz_admin"},
		{"a role that may bypass row security", func(t *testing.T, d *Dump) {
			d.Roles = edit(t, d.Roles, "ctrlz_admin WITH NOSUPERUSER NOBYPASSRLS", "ctrlz_admin WITH NOSUPERUSER BYPASSRLS")
		}, "BYPASSRLS"},
		{"an extra grant", func(_ *testing.T, d *Dump) {
			d.Schema += "GRANT SELECT ON TABLE ctrlz.users TO ctrlz_admin;\n"
		}, "a right a clean database does not give: ctrlz_admin | TABLE ctrlz.users |  | SELECT"},
		{"one more right in a line", func(t *testing.T, d *Dump) {
			d.Schema = edit(t, d.Schema, "GRANT SELECT,UPDATE ON TABLE ctrlz.update_status", "GRANT SELECT,DELETE,UPDATE ON TABLE ctrlz.update_status")
		}, "ctrlz.update_status |  | DELETE"},
		{"a right on one more column", func(t *testing.T, d *Dump) {
			d.Schema = edit(t, d.Schema, `UPDATE("name") ON TABLE`, `UPDATE(id,"name") ON TABLE`)
		}, "ctrlz.tenants | id | UPDATE"},
		{"a grant to PUBLIC", func(_ *testing.T, d *Dump) {
			d.Schema += "GRANT SELECT ON TABLE ctrlz.tenants TO PUBLIC;\n"
		}, "PUBLIC"},
		{"the revoke from PUBLIC gone", func(t *testing.T, d *Dump) {
			d.Schema = edit(t, d.Schema, "REVOKE ALL ON FUNCTION ctrlz.f(p uuid) FROM PUBLIC;\n", "")
		}, "only in a clean database: REVOKE ALL ON FUNCTION"},
		{"a grant option", func(t *testing.T, d *Dump) {
			d.Schema = edit(t, d.Schema, "ON SCHEMA ctrlz TO ctrlz_admin;", "ON SCHEMA ctrlz TO ctrlz_admin WITH GRANT OPTION;")
		}, "WITH GRANT OPTION"},
		{"default privileges", func(_ *testing.T, d *Dump) {
			d.Schema += "ALTER DEFAULT PRIVILEGES FOR ROLE ctrlz_migrator IN SCHEMA ctrlz GRANT SELECT ON TABLES TO ctrlz_admin;\n"
		}, "ALTER DEFAULT PRIVILEGES"},
		{"a line the tool can not split", func(_ *testing.T, d *Dump) {
			d.Schema += "GRANT SELECT ON LARGE OBJECT 5 TO ctrlz_admin;\n"
		}, "only in the live database: GRANT SELECT ON LARGE OBJECT"},
		{"a second statement after a grant in one line", func(t *testing.T, d *Dump) {
			d.Schema = edit(t, d.Schema, "TO ctrlz_admin;\nGRANT SELECT,INSERT ON TABLE ctrlz.bundle_uploads",
				"TO ctrlz_admin; DROP POLICY tenant_isolation ON ctrlz.users;\nGRANT SELECT,INSERT ON TABLE ctrlz.bundle_uploads")
		}, "DROP POLICY"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			live := clean()
			c.plant(t, &live)
			d := Compare(live, clean())
			if all := strings.Join(d.Refused, "\n"); !strings.Contains(all, c.want) {
				t.Errorf("refused %q, want a line with %q; lacking %q", d.Refused, c.want, d.Lacking)
			}
		})
	}
}

// A lacking right of PUBLIC is not one the operator can accept: only a role's can be.
func TestCompareDoesNotOfferARightOfPublic(t *testing.T) {
	c := clean()
	c.Schema += "GRANT USAGE ON SCHEMA public TO PUBLIC;\n"
	d := Compare(clean(), c)
	if len(d.Lacking) != 0 || len(d.Refused) != 1 || !strings.Contains(d.Refused[0], "PUBLIC") {
		t.Errorf("refused %q, lacking %q", d.Refused, d.Lacking)
	}
}

// A statement that only looks like a GRANT inside a body or a string is no right. Mutation: cutting a dump at every semicolon.
func TestStatementsKeepQuotedTextWhole(t *testing.T) {
	got := statements("CREATE FUNCTION f() AS $a$ x; $$ y; $a$;\nSELECT 'a;''b', \"c;d\", E'\\';e';\n-- f;\nSELECT $1;")
	want := []string{"CREATE FUNCTION f() AS $a$ x; $$ y; $a$;", `SELECT 'a;''b', "c;d", E'\';e';`, "SELECT $1;"}
	if !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

// A SQL-standard body holds semicolons outside quotes, which statements would cut apart, so that two functions could swap their
// pieces unseen. No migration has one; the day one does, statements has to learn it first.
func TestNoMigrationHasABodyOutsideQuotes(t *testing.T) {
	files := 0
	err := fs.WalkDir(pgmigrations.Migrations, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".sql") {
			return err
		}
		b, err := fs.ReadFile(pgmigrations.Migrations, p)
		if err != nil {
			return err
		}
		files++
		if strings.Contains(strings.ToUpper(string(b)), "BEGIN ATOMIC") {
			t.Errorf("%s has a BEGIN ATOMIC body, which adoptschema can not cut", p)
		}
		return nil
	})
	if err != nil || files < 10 {
		t.Fatalf("%d migrations read: %v", files, err)
	}
}
