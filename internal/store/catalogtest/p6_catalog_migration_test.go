package catalogtest_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// The tests of migration 0121 (docs/specs/p6-catalog.md 3.2 and 17.2): each role over its own login, so that a grant, a constraint or a trigger that
// goes wrong fails here and not in a review. They run on the Postgres of the CI (D69); the structural half (grants, foreign keys, free-form columns) is the
// catalog checks and the golden grant files.

const sha32 = `decode(repeat('ab', 32), 'hex')`

// pgQuote is a SQL string literal of s (standard strings: only the quote is doubled).
func pgQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func sha(n int) string { return fmt.Sprintf(`decode(repeat('%02x', 32), 'hex')`, n) }

// version inserts a catalog_versions row in a state; the key is a placeholder.
func version(n int, state string) string {
	return fmt.Sprintf(`INSERT INTO ctrlz.catalog_versions (version, key, state) VALUES (%d, decode(repeat('01', 16), 'hex'), '%s')`, n, state)
}

// TestP6CatalogVersionsOneCurrentOnePrevious: the unique indexes of 3.2 item 2 and the closed state and trigger lists.
func TestP6CatalogVersionsOneCurrentOnePrevious(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	want(t, "one of each state", h.seq("worker", nil, version(1, "current"), version(2, "previous"), version(3, "staged"), version(4, "failed"), version(5, "retired")), "")
	want(t, "two current", h.seq("worker", nil, version(1, "current"), version(2, "current")), "23505")
	want(t, "two previous", h.seq("worker", nil, version(1, "previous"), version(2, "previous")), "23505")
	want(t, "many failed and retired", h.seq("worker", nil, version(1, "failed"), version(2, "failed"), version(3, "retired"), version(4, "retired")), "")
	want(t, "an unknown state", h.seq("worker", nil, version(1, "gone")), "23514")
	want(t, "an unknown trigger", h.seq("worker", nil,
		`INSERT INTO ctrlz.catalog_versions (version, key, trigger) VALUES (1, decode(repeat('01', 16), 'hex'), 'cron')`), "23514")
	want(t, "the trigger of a row made without one", h.seq("worker", nil, version(1, "staged"),
		`DO $$ BEGIN IF (SELECT trigger FROM ctrlz.catalog_versions WHERE version = 1) <> 'fixture' THEN RAISE EXCEPTION 'default'; END IF; END $$`), "")
	// A previous that becomes current needs the current to leave first: the order CatalogRelease takes.
	want(t, "the promotion in the wrong order", h.seq("worker", nil, version(1, "current"), version(2, "previous"),
		`UPDATE ctrlz.catalog_versions SET state = 'current' WHERE version = 2`), "23505")
	want(t, "the promotion in the right order", h.seq("worker", nil, version(1, "current"), version(2, "previous"),
		`UPDATE ctrlz.catalog_versions SET state = 'failed' WHERE version = 1`, `UPDATE ctrlz.catalog_versions SET state = 'current' WHERE version = 2`), "")
	// The compiler marks a version failed with the state alone, and writes nothing else of it.
	want(t, "the compiler fails a version", h.seq("compiler", nil, version(1, "current"), `UPDATE ctrlz.catalog_versions SET state = 'failed' WHERE version = 1`), "42501")
	h.exec(version(9, "current"))
	want(t, "the compiler fails a version it did not make", h.seq("compiler", nil, `UPDATE ctrlz.catalog_versions SET state = 'failed' WHERE version = 9`), "")
	want(t, "the compiler writes the report", h.seq("compiler", nil, `UPDATE ctrlz.catalog_versions SET report = '{}' WHERE version = 9`), "42501")
	want(t, "the admin writes a version", h.seq("admin", nil, version(10, "staged")), "42501")
	want(t, "the admin reads the versions", h.seq("admin", nil, `SELECT version, state, report FROM ctrlz.catalog_versions`), "")
}

// TestP6CatalogFilesBelongToTheirVersion: the foreign keys and the cascade of 3.2 item 3, and the rewrite key of 4 item 2.
func TestP6CatalogFilesBelongToTheirVersion(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	table := func(v int) string {
		return fmt.Sprintf(`INSERT INTO ctrlz.catalog_filter_table (filter_id, mode, version, hash, size, entries) VALUES ('ads-trackers', 'strict', %d, %s, 10, 2)`, v, sha(7))
	}
	file := func(v int, kind string) string {
		return fmt.Sprintf(`INSERT INTO ctrlz.catalog_file (version, kind, hash, size, entries) VALUES (%d, '%s', %s, 1, 1)`, v, kind, sha(8))
	}
	rewrite := func(v int, kind, name string) string {
		return fmt.Sprintf(`INSERT INTO ctrlz.catalog_rewrites (version, kind, name, target) VALUES (%d, '%s', '%s', 'x.example.test')`, v, kind, name)
	}
	want(t, "a table of a version that does not exist", h.seq("worker", nil, table(1)), "23503")
	want(t, "a file of a version that does not exist", h.seq("worker", nil, file(1, "service")), "23503")
	want(t, "a rewrite of a version that does not exist", h.seq("worker", nil, rewrite(1, "youtube", "a.example.test")), "23503")
	want(t, "the rows of a version", h.seq("worker", nil, version(1, "staged"), table(1), file(1, "service"), file(1, "category"), file(1, "no_redirect"),
		rewrite(1, "youtube", "a.example.test")), "")
	want(t, "a file of an unknown kind", h.seq("worker", nil, version(1, "staged"), file(1, "logo")), "23514")
	want(t, "a file twice", h.seq("worker", nil, version(1, "staged"), file(1, "service"), file(1, "service")), "23505")
	want(t, "a short hash", h.seq("worker", nil, version(1, "staged"),
		`INSERT INTO ctrlz.catalog_file (version, kind, hash, size, entries) VALUES (1, 'service', decode('ab', 'hex'), 1, 1)`), "23514")
	want(t, "a negative size", h.seq("worker", nil, version(1, "staged"),
		`INSERT INTO ctrlz.catalog_file (version, kind, hash, size, entries) VALUES (1, 'service', `+sha32+`, -1, 1)`), "23514")
	want(t, "a rewrite of an unknown kind", h.seq("worker", nil, version(1, "staged"), rewrite(1, "bing", "a.example.test")), "23514")
	want(t, "one name in two kinds", h.seq("worker", nil, version(1, "staged"), rewrite(1, "youtube", "a.example.test"), rewrite(1, "safe_search", "a.example.test")), "")
	want(t, "one name twice in a kind", h.seq("worker", nil, version(1, "staged"), rewrite(1, "youtube", "a.example.test"), rewrite(1, "youtube", "a.example.test")), "23505")
	// Deleting the version takes its rows with it.
	want(t, "the cascade", h.seq("worker", nil, version(1, "staged"), table(1), file(1, "service"), rewrite(1, "youtube", "a.example.test"),
		`DELETE FROM ctrlz.catalog_versions WHERE version = 1`,
		`DO $$ BEGIN IF (SELECT count(*) FROM ctrlz.catalog_filter_table WHERE version = 1) + (SELECT count(*) FROM ctrlz.catalog_file WHERE version = 1)
  + (SELECT count(*) FROM ctrlz.catalog_rewrites WHERE version = 1) <> 0 THEN RAISE EXCEPTION 'rows left'; END IF; END $$`), "")
	// The hub and the compiler read the file table and write none of the three.
	for _, r := range []string{"hub", "compiler", "admin"} {
		want(t, r+" reads the file table", h.seq(r, nil, `SELECT version, kind, hash, size, entries FROM ctrlz.catalog_file`), "")
		want(t, r+" writes the file table", h.seq(r, nil, version(1, "staged"), file(1, "service")), "42501")
	}
	want(t, "the tenant reads the file table", h.seq("tenant", nil, `SELECT kind FROM ctrlz.catalog_file`), "42501")
}

// TestP6CatalogContentHasOneWriter: the worker writes the content of the catalogue and the admin only reads it (3.2 item 11).
func TestP6CatalogContentHasOneWriter(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	svc := `INSERT INTO ctrlz.catalog_service (slug, wire_id, category_id, name_en, name_fa) VALUES ('x-svc', 60000, 'audio', 'X', 'ایکس')`
	want(t, "the worker makes a service", h.seq("worker", nil, svc), "")
	want(t, "the worker deletes one", h.seq("worker", nil, svc, `DELETE FROM ctrlz.catalog_service WHERE slug = 'x-svc'`), "")
	want(t, "the admin makes a service", h.seq("admin", nil, svc), "42501")
	for _, tbl := range []string{"catalog_service", "catalog_service_domain", "catalog_service_alias", "catalog_protected_domains", "catalog_infra_denylist",
		"catalog_no_redirect_domain", "catalog_common_domains", "catalog_filter", "catalog_filter_mode", "catalog_filter_table", "catalog_rewrites", "catalog_versions",
		"catalog_service_category", "geoip_versions"} {
		want(t, "the admin reads "+tbl, h.seq("admin", nil, `SELECT count(*) FROM ctrlz.`+tbl), "")
		want(t, "the admin deletes from "+tbl, h.seq("admin", nil, `DELETE FROM ctrlz.`+tbl), "42501")
		want(t, "the admin updates "+tbl, h.seq("admin", nil, `UPDATE ctrlz.`+tbl+` SET `+firstColumn(tbl)+` = `+firstColumn(tbl)), "42501")
	}
	// The three lists keep the canonical form 0070 gave the never-proxied list.
	for _, tbl := range []string{"catalog_protected_domains", "catalog_infra_denylist"} {
		want(t, tbl+" takes a canonical name", h.seq("worker", nil, `INSERT INTO ctrlz.`+tbl+` (pattern) VALUES ('a.example.test')`), "")
		want(t, tbl+" refuses upper case", h.seq("worker", nil, `INSERT INTO ctrlz.`+tbl+` (pattern) VALUES ('A.example.test')`), "23514")
		want(t, tbl+" refuses a dot at the end", h.seq("worker", nil, `INSERT INTO ctrlz.`+tbl+` (pattern) VALUES ('a.example.test.')`), "23514")
		want(t, tbl+" refuses an origin of its own", h.seq("worker", nil, `INSERT INTO ctrlz.`+tbl+` (pattern, origin) VALUES ('a.example.test', 'bot')`), "23514")
	}
	want(t, "the no-redirect flags", h.seq("worker", nil, `INSERT INTO ctrlz.catalog_no_redirect_domain (pattern, scope, flags) VALUES ('a.example.test', 'domain', '{a,b}')`), "")
	want(t, "the no-redirect flags with a null", h.seq("worker", nil, `INSERT INTO ctrlz.catalog_no_redirect_domain (pattern, scope, flags) VALUES ('a.example.test', 'domain', '{a,NULL}')`), "23514")
	// The category numbers on the wire: 101 to 112, in id order, one each.
	got, code := h.texts("admin", nil, `SELECT id || '=' || wire FROM ctrlz.catalog_service_category ORDER BY wire`)
	want(t, "the category numbers", code, "")
	if len(got) != 12 || got[0] != "audio=101" || got[11] != "video=112" {
		t.Errorf("category numbers %v", got)
	}
	want(t, "a category number out of range", h.seq("worker", nil, `UPDATE ctrlz.catalog_service_category SET wire = 113 WHERE id = 'audio'`), "23514")
	want(t, "a category number twice", h.seq("worker", nil, `UPDATE ctrlz.catalog_service_category SET wire = 102 WHERE id = 'audio'`), "23505")
}

// firstColumn is a column of the table that exists in every table above, for a no-op UPDATE whose only question is the grant.
func firstColumn(tbl string) string {
	switch tbl {
	case "catalog_versions":
		return "version"
	case "catalog_filter":
		return "id"
	case "catalog_filter_table", "catalog_filter_mode":
		return "mode"
	case "catalog_service_domain", "catalog_service_alias":
		return "slug"
	case "catalog_protected_domains", "catalog_infra_denylist", "catalog_no_redirect_domain":
		return "pattern"
	case "catalog_common_domains":
		return "pattern"
	case "catalog_rewrites":
		return "name"
	case "geoip_versions":
		return "kind"
	}
	return "name_en"
}

// TestP6CatalogSourcesAndRevisions: 3.2 items 1 and 11, K1 (only the worker reads a body) and the one-accepted, one-held rule of 6.3.
func TestP6CatalogSourcesAndRevisions(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	src := func(id string) string {
		return fmt.Sprintf(`INSERT INTO ctrlz.catalog_sources (id, class) VALUES ('%s', 'filters')`, id)
	}
	rev := func(source string, n int, state string) string {
		return fmt.Sprintf(`INSERT INTO ctrlz.catalog_revisions (source_id, sha256, origin, state, body) VALUES ('%s', %s, 'online', '%s', '\x6162')`, source, sha(n), state)
	}
	want(t, "the worker makes sources", h.seq("worker", nil, src("base"), src("hagezi/pro"), src("geosite/geolocation-!cn")), "")
	want(t, "the admin makes a source", h.seq("admin", nil, src("base")), "42501")
	want(t, "an id of the wrong form", h.seq("worker", nil, src("Base")), "23514")
	want(t, "a class that is none", h.seq("worker", nil, `INSERT INTO ctrlz.catalog_sources (id, class) VALUES ('x', 'lists')`), "23514")
	// The admin switches a source on or off and nothing else; base stays on.
	h.exec(src("base"))
	h.exec(src("hagezi/pro"))
	want(t, "the admin switches a source off", h.seq("admin", nil, `UPDATE ctrlz.catalog_sources SET enabled = false WHERE id = 'hagezi/pro'`), "")
	want(t, "the admin switches base off", h.seq("admin", nil, `UPDATE ctrlz.catalog_sources SET enabled = false WHERE id = 'base'`), "23514")
	want(t, "the admin sets a state", h.seq("admin", nil, `UPDATE ctrlz.catalog_sources SET state = 'held' WHERE id = 'hagezi/pro'`), "42501")
	want(t, "the worker sets a state", h.seq("worker", nil, `UPDATE ctrlz.catalog_sources SET state = 'held', failures = 2, last_error = 'parse_rate' WHERE id = 'hagezi/pro'`), "")
	want(t, "an unknown state", h.seq("worker", nil, `UPDATE ctrlz.catalog_sources SET state = 'sick' WHERE id = 'hagezi/pro'`), "23514")
	// parsing and its count go together.
	want(t, "parsing with no count", h.seq("worker", nil, `UPDATE ctrlz.catalog_sources SET parsing = `+sha32+` WHERE id = 'hagezi/pro'`), "23514")
	want(t, "parsing with its count", h.seq("worker", nil, `UPDATE ctrlz.catalog_sources SET parsing = `+sha32+`, parsing_tries = 1 WHERE id = 'hagezi/pro'`), "")
	want(t, "a count with no body", h.seq("worker", nil, `UPDATE ctrlz.catalog_sources SET parsing_tries = 1 WHERE id = 'hagezi/pro'`), "23514")
	want(t, "the tenant reads sources", h.seq("tenant", nil, `SELECT id FROM ctrlz.catalog_sources`), "42501")

	// Revisions.
	want(t, "the worker records a revision", h.seq("worker", nil, rev("base", 1, "accepted")), "")
	want(t, "the admin records a revision", h.seq("admin", nil, rev("base", 1, "accepted")), "42501")
	h.exec(rev("base", 1, "accepted"))
	want(t, "a second accepted revision", h.seq("worker", nil, rev("base", 2, "accepted")), "23505")
	want(t, "an accepted revision of another source", h.seq("worker", nil, rev("hagezi/pro", 2, "accepted")), "")
	want(t, "a previous and a rejected beside it", h.seq("worker", nil, rev("base", 2, "previous"), rev("base", 3, "rejected"), rev("base", 4, "rejected")), "")
	want(t, "two held", h.seq("worker", nil, rev("base", 2, "held"), rev("base", 3, "held")), "23505")
	want(t, "the same body twice", h.seq("worker", nil, rev("base", 1, "previous")), "23505")
	want(t, "an unknown reason", h.seq("worker", nil,
		`INSERT INTO ctrlz.catalog_revisions (source_id, sha256, origin, state, reasons) VALUES ('base', `+sha(5)+`, 'online', 'held', '{size,whim}')`), "23514")
	want(t, "a known reason", h.seq("worker", nil,
		`INSERT INTO ctrlz.catalog_revisions (source_id, sha256, origin, state, reasons) VALUES ('base', `+sha(5)+`, 'online', 'held', '{size,churn}')`), "")
	want(t, "a short digest", h.seq("worker", nil,
		`INSERT INTO ctrlz.catalog_revisions (source_id, sha256, origin, state) VALUES ('base', decode('ab', 'hex'), 'online', 'held')`), "23514")
	want(t, "an origin that is none", h.seq("worker", nil,
		`INSERT INTO ctrlz.catalog_revisions (source_id, sha256, origin, state) VALUES ('base', `+sha(5)+`, 'mirror', 'held')`), "23514")
	// K1: the worker reads the body, the admin reads everything else.
	want(t, "the worker reads the body", h.seq("worker", nil, `SELECT body FROM ctrlz.catalog_revisions`), "")
	want(t, "the admin reads the body", h.seq("admin", nil, `SELECT body FROM ctrlz.catalog_revisions`), "42501")
	want(t, "the admin reads every column", h.seq("admin", nil, `SELECT * FROM ctrlz.catalog_revisions`), "42501")
	want(t, "the admin reads the list", h.seq("admin", nil,
		`SELECT id, source_id, sha256, upstream_version, upstream_time, bytes, counts, origin, state, reasons, sample, licence_text, fetched_at, decided_by, decided_at FROM ctrlz.catalog_revisions`), "")
	want(t, "the admin decides a revision", h.seq("admin", nil, `UPDATE ctrlz.catalog_revisions SET state = 'rejected'`), "42501")
	for _, r := range []string{"hub", "compiler", "tenant", "keytool"} {
		want(t, r+" reads revisions", h.seq(r, nil, `SELECT source_id FROM ctrlz.catalog_revisions`), "42501")
	}
	// A source that leaves takes its revisions along; a version that names a revision is another matter (geoip_versions, below).
	want(t, "a source deleted with its revisions", h.seq("worker", nil, `DELETE FROM ctrlz.catalog_sources WHERE id = 'base'`,
		`DO $$ BEGIN IF (SELECT count(*) FROM ctrlz.catalog_revisions WHERE source_id = 'base') <> 0 THEN RAISE EXCEPTION 'left'; END IF; END $$`), "")
	// geoip_versions names its revision, and a revision that a version names is not deleted.
	h.exec(`INSERT INTO ctrlz.geoip_versions (kind, version, sha256, revision_id) SELECT 'country', '2026-12', ` + sha32 + `, id FROM ctrlz.catalog_revisions WHERE source_id = 'base'`)
	want(t, "a revision a geoip version names", h.seq("worker", nil, `DELETE FROM ctrlz.catalog_revisions WHERE source_id = 'base'`), "23503")
	want(t, "the worker writes a geoip version", h.seq("worker", nil,
		`INSERT INTO ctrlz.geoip_versions (kind, version, sha256, build_epoch) VALUES ('asn', '2026-12', `+sha32+`, now())`), "")
}

// TestP6CatalogRequestsAndOverrides: what the admin asks of the worker and what it overrides (3.2 item 11, 15.1).
func TestP6CatalogRequestsAndOverrides(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	req := func(kind string, n int) string {
		return fmt.Sprintf(`INSERT INTO ctrlz.catalog_requests (kind, params_sha256) VALUES ('%s', %s)`, kind, sha(n))
	}
	want(t, "the admin asks", h.seq("admin", nil, req("rebuild", 1)), "")
	want(t, "the worker asks", h.seq("worker", nil, req("rebuild", 1)), "42501")
	want(t, "an unknown kind", h.seq("admin", nil, req("burn", 1)), "23514")
	want(t, "the same request twice while one is open", h.seq("admin", nil, req("rebuild", 1), req("rebuild", 1)), "23505")
	want(t, "another request of the same kind", h.seq("admin", nil, req("rebuild", 1), req("rebuild", 2)), "")
	want(t, "the same request after it ended", h.seq("", nil, req("rebuild", 1), `UPDATE ctrlz.catalog_requests SET state = 'done'`, req("rebuild", 1)), "")
	want(t, "the admin sets the answer", h.seq("admin", nil, req("rebuild", 1), `UPDATE ctrlz.catalog_requests SET state = 'done'`), "42501")
	want(t, "the admin sets the state while asking", h.seq("admin", nil,
		`INSERT INTO ctrlz.catalog_requests (kind, params_sha256, state) VALUES ('rebuild', `+sha(1)+`, 'done')`), "42501")
	want(t, "the worker answers", h.seq("", nil, req("rebuild", 1), `SET LOCAL ROLE ctrlz_worker`,
		`UPDATE ctrlz.catalog_requests SET state = 'running'`, `UPDATE ctrlz.catalog_requests SET state = 'failed', error = 'nothing_to_restore', finished_at = now()`), "")
	want(t, "the worker rewrites the kind", h.seq("", nil, req("rebuild", 1), `SET LOCAL ROLE ctrlz_worker`, `UPDATE ctrlz.catalog_requests SET kind = 'restore'`), "42501")
	want(t, "the worker deletes the old ones", h.seq("worker", nil, `DELETE FROM ctrlz.catalog_requests WHERE created_at < now() - interval '90 days'`), "")
	want(t, "the admin deletes one", h.seq("admin", nil, `DELETE FROM ctrlz.catalog_requests`), "42501")
	want(t, "the long error", h.seq("", nil, req("rebuild", 1), `UPDATE ctrlz.catalog_requests SET error = repeat('x', 501)`), "23514")
	for _, r := range []string{"tenant", "hub", "compiler"} {
		want(t, r+" reads requests", h.seq(r, nil, `SELECT kind FROM ctrlz.catalog_requests`), "42501")
		want(t, r+" reads overrides", h.seq(r, nil, `SELECT key FROM ctrlz.catalog_overrides`), "42501")
	}

	ov := func(target, key string) string {
		return fmt.Sprintf(`INSERT INTO ctrlz.catalog_overrides (target, key, op, value, note) VALUES ('%s', '%s', 'set', '{"redirect_allowed": false}', 'why')`, target, key)
	}
	want(t, "the admin overrides", h.seq("admin", nil, ov("service", "x-svc")), "")
	want(t, "the worker overrides", h.seq("worker", nil, ov("service", "x-svc")), "42501")
	want(t, "an override of an unknown target", h.seq("admin", nil, ov("endpoint", "x")), "23514")
	want(t, "an override twice", h.seq("admin", nil, ov("service", "x-svc"), ov("service", "x-svc")), "23505")
	want(t, "the same key of another target", h.seq("admin", nil, ov("service", "x-svc"), ov("alias", "x-svc")), "")
	want(t, "an empty key", h.seq("admin", nil, ov("service", "")), "23514")
	want(t, "an override of the admin's own making", h.seq("admin", nil, ov("service", "x-svc"), `DELETE FROM ctrlz.catalog_overrides`), "")
	want(t, "the admin edits an override", h.seq("", nil, ov("service", "x-svc"), `SET LOCAL ROLE ctrlz_admin`, `UPDATE ctrlz.catalog_overrides SET op = 'remove'`), "42501")
	want(t, "the worker reads the overrides", h.seq("worker", nil, `SELECT target, key, op, value FROM ctrlz.catalog_overrides`), "")
	want(t, "the worker deletes an override", h.seq("worker", nil, `DELETE FROM ctrlz.catalog_overrides`), "42501")
}

// TestP6CatalogPublicSourcesAndChecks: the tenant reads what it shows on the data-sources page and nothing of the importer.
func TestP6CatalogPublicSourcesAndChecks(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	ins := `INSERT INTO ctrlz.catalog_public_sources (id, version) VALUES ('hagezi/pro', '2026.1209.1')`
	want(t, "the worker writes a public source", h.seq("worker", nil, ins), "")
	want(t, "the admin writes a public source", h.seq("admin", nil, ins), "42501")
	want(t, "the tenant writes a public source", h.seq("tenant", nil, ins), "42501")
	// The version is shown to every tenant and comes from upstream metadata: a form, not prose, and no control or bidi character.
	form := func(v string) string {
		return h.seq("worker", nil, `INSERT INTO ctrlz.catalog_public_sources (id, version) VALUES ('hagezi/pro', `+pgQuote(v)+`)`)
	}
	for _, ok := range []string{"2026.1209.1", "v1.2.3+build:5", "2026-12"} {
		want(t, "the version "+ok, form(ok), "")
	}
	for _, bad := range []string{"call us now", string(rune(0x202e)) + "2026", "a\nb", "-1", "", "2026/12"} {
		want(t, "the version "+bad, form(bad), "23514")
	}
	h.exec(ins)
	for _, r := range []string{"tenant", "admin", "worker"} {
		got, code := h.texts(r, nil, `SELECT id FROM ctrlz.catalog_public_sources`)
		want(t, r+" reads the public sources", code, "")
		if len(got) != 1 || got[0] != "hagezi/pro" {
			t.Errorf("%s reads %v", r, got)
		}
	}
	for _, r := range []string{"hub", "compiler"} {
		want(t, r+" reads the public sources", h.seq(r, nil, `SELECT id FROM ctrlz.catalog_public_sources`), "42501")
	}
	// Domain checks are the worker's, read by the admin; the state is a closed list.
	want(t, "the worker records a check", h.seq("worker", nil, `INSERT INTO ctrlz.catalog_domain_check (pattern, state) VALUES ('a.example.test', 'dead')`), "")
	want(t, "an unknown check state", h.seq("worker", nil, `INSERT INTO ctrlz.catalog_domain_check (pattern, state) VALUES ('a.example.test', 'maybe')`), "23514")
	want(t, "the admin reads checks", h.seq("admin", nil, `SELECT pattern, state FROM ctrlz.catalog_domain_check`), "")
	want(t, "the admin writes a check", h.seq("admin", nil, `INSERT INTO ctrlz.catalog_domain_check (pattern) VALUES ('a.example.test')`), "42501")
	want(t, "the tenant reads checks", h.seq("tenant", nil, `SELECT pattern FROM ctrlz.catalog_domain_check`), "42501")
}

// TestP6CatalogJobKindsPerRole: the worker queues locations_changed and nothing else, the hub domain_change and nothing else, and any other role
// queues any kind as before (the trigger admin_jobs_hub_kind, 3.2 item 8).
func TestP6CatalogJobKindsPerRole(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	job := func(kind string) string {
		return fmt.Sprintf(`INSERT INTO ctrlz.admin_jobs (kind, params) VALUES ('%s', '{}'::jsonb)`, kind)
	}
	want(t, "the worker queues locations_changed", h.seq("worker", nil, job("locations_changed")), "")
	want(t, "the worker queues pair_change", h.seq("worker", nil, job("pair_change")), "42501")
	want(t, "the worker queues domain_change", h.seq("worker", nil, job("domain_change")), "42501")
	want(t, "the hub queues domain_change", h.seq("hub", nil, job("domain_change")), "")
	want(t, "the hub queues locations_changed", h.seq("hub", nil, job("locations_changed")), "42501")
	want(t, "the admin queues locations_changed", h.seq("admin", nil, job("locations_changed")), "")
	want(t, "the worker sets the creator", h.seq("worker", nil, `INSERT INTO ctrlz.admin_jobs (kind, params, created_by) VALUES ('locations_changed', '{}'::jsonb, NULL)`), "42501")
	// The worker ends the job a newer change supersedes: the grant it held before.
	want(t, "the worker supersedes a job", h.seq("", nil, job("locations_changed"), `SET LOCAL ROLE ctrlz_worker`,
		`UPDATE ctrlz.admin_jobs SET state = 'failed', finished_at = now() WHERE kind = 'locations_changed'`), "")
}

// TestP6CatalogReleaseLock: who may take the release lock, and that two takers wait for each other (6.5).
func TestP6CatalogReleaseLock(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	for _, r := range []string{"compiler", "worker"} {
		want(t, r+" takes the release lock", h.seq(r, nil, `SELECT ctrlz_fn.catalog_release_lock()`), "")
	}
	for _, r := range []string{"hub", "tenant", "admin", "keytool", "domain_apply"} {
		want(t, r+" takes the release lock", h.seq(r, nil, `SELECT ctrlz_fn.catalog_release_lock()`), "42501")
	}
	want(t, "the worker calls pg_advisory_xact_lock", h.seq("worker", nil, `SELECT pg_catalog.pg_advisory_xact_lock(1)`), "42501")
	// The two locks are different keys: a holder of the log's lock does not make the release wait.
	want(t, "the log lock and the release lock", h.seq("compiler", nil, `SELECT ctrlz_fn.config_log_lock()`, `SELECT ctrlz_fn.catalog_release_lock()`), "")

	observer := h.fresh()
	first, err := h.super.Begin(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Rollback(h.ctx)
	if _, err := first.Exec(h.ctx, "SET LOCAL ROLE ctrlz_compiler"); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Exec(h.ctx, `SELECT ctrlz_fn.catalog_release_lock()`); err != nil {
		t.Fatal(err)
	}
	other := h.fresh()
	second, err := other.Begin(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Rollback(h.ctx)
	if _, err := second.Exec(h.ctx, "SET LOCAL ROLE ctrlz_worker"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := second.Exec(h.ctx, `SELECT ctrlz_fn.catalog_release_lock()`)
		done <- err
	}()
	pid := int(second.Conn().PgConn().PID())
	testwait.Until(t, 10*time.Second, "the worker to wait for the release lock", func() bool {
		var n int
		if err := observer.QueryRow(h.ctx, "SELECT count(*) FROM pg_stat_activity WHERE pid = $1 AND wait_event_type = 'Lock'", pid).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	})
	select {
	case err := <-done:
		t.Fatalf("the worker took the release lock while the compiler held it (%v)", err)
	default:
	}
	if err := first.Commit(h.ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("the worker's lock after the compiler committed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("the worker still waits after the compiler committed")
	}
}

// TestP6CatalogAlertKindsClose: the worker closes the kinds of 6.6 that it raises and that the compiler raises, the hub closes the node kind, and
// neither function closes a kind of the other's list (the allow list of each).
func TestP6CatalogAlertKindsClose(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	alert := func(kind, key string) {
		h.exec(`INSERT INTO ctrlz.alerts (severity, kind, params) VALUES ('warning', $1, jsonb_build_object('key', $2::text))`, kind, key)
	}
	call := func(role, fn, kind, key string) string {
		got, code := h.texts(role, nil, fmt.Sprintf(`SELECT ctrlz_fn.%s('%s', '%s')::text`, fn, kind, key))
		if code != "" {
			return code
		}
		return got[0]
	}
	kinds := []string{"catalog_source_stale", "catalog_change_held", "catalog_filter_unavailable", "catalog_sentinel", "catalog_build_failed", "catalog_restored", "catalog_failed"}
	for _, k := range kinds {
		alert(k, "base")
	}
	alert("catalog_node_lag", nodeC1)
	for _, k := range kinds {
		if got := call("worker", "worker_alert_close", k, "other"); got != "0" {
			t.Errorf("the worker closes %s rows of %s for a key with none, want 0", got, k)
		}
		if got := call("worker", "worker_alert_close", k, "base"); got != "1" {
			t.Errorf("the worker closes %s rows of %s, want 1", got, k)
		}
	}
	if got := call("worker", "worker_alert_close", "catalog_node_lag", nodeC1); got != "0" {
		t.Errorf("the worker closes %s rows of the hub's kind, want 0", got)
	}
	if got := call("hub", "node_alert_close", "catalog_failed", nodeC1); got != "0" {
		t.Errorf("the hub closes %s rows of a worker kind, want 0", got)
	}
	if got := call("hub", "node_alert_close", "catalog_node_lag", nodeC1); got != "1" {
		t.Errorf("the hub closes %s rows of catalog_node_lag, want 1", got)
	}
	if got := call("worker", "node_alert_close", "catalog_node_lag", nodeC1); got != "42501" {
		t.Errorf("the worker calls node_alert_close: %q, want 42501", got)
	}
}
