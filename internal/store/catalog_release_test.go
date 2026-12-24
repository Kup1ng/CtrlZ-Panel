package store_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The store methods of migration 0121 (docs/specs/p6-catalog.md 3.2, 6.5) through each role's own login, as the importer, the compiler, the hub, the
// admin routes and the tenant pages will call them. Container tests: they run on GitHub (D69).

func digest(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }

func stage(t *testing.T, g store.GlobalTx, trigger string) int64 {
	t.Helper()
	v, err := g.CatalogVersionStage(digest("key")[:16], nil, trigger, []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// TestCatalogReleaseMovesTheStates: the staged version becomes current, the current previous and the previous retired, each in one transaction, and a
// release of a version that is not staged changes nothing.
func TestCatalogReleaseMovesTheStates(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	var v1, v2, v3 int64
	global(t, ctx, worker, func(g store.GlobalTx) error {
		v1 = stage(t, g, "schedule")
		if err := g.CatalogVersionBuilt(v1, []byte(`{"ok":true}`), 1200); err != nil {
			return err
		}
		r, err := g.CatalogRelease(v1, false)
		if err != nil || r.Retired != 0 || r.Previous != 0 {
			t.Errorf("the first release: %+v %v", r, err)
		}
		v2 = stage(t, g, "admin")
		if r, err = g.CatalogRelease(v2, false); err != nil || r.Retired != 0 || r.Previous != v1 {
			t.Errorf("the second release: %+v %v", r, err)
		}
		v3 = stage(t, g, "schedule")
		if r, err = g.CatalogRelease(v3, false); err != nil || r.Retired != v1 || r.Previous != v2 {
			t.Errorf("the third release: %+v %v", r, err)
		}
		return nil
	})
	global(t, ctx, worker, func(g store.GlobalTx) error {
		want := map[int64]string{v1: "retired", v2: "previous", v3: "current"}
		for v, state := range want {
			row, ok, err := g.CatalogVersionGet(v)
			if err != nil || !ok || row.State != state {
				t.Errorf("version %d: %+v %v %v, want %s", v, row, ok, err, state)
			}
			if state == "current" && row.ReleasedAt == nil {
				t.Errorf("the current version has no released_at")
			}
			if state == "retired" && row.RetiredAt == nil {
				t.Errorf("the retired version has no retired_at")
			}
		}
		return nil
	})
	// A release of a version that is not staged fails whole, and the transaction that ran it leaves the states as they were.
	err := worker.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		_, err := g.CatalogRelease(v1, false)
		return err
	})
	if !errors.Is(err, store.ErrCatalogVersionState) {
		t.Fatalf("a release of a retired version: %v", err)
	}
	global(t, ctx, worker, func(g store.GlobalTx) error {
		if row, _, _ := g.CatalogVersionGet(v3); row.State != "current" {
			t.Errorf("the current version after a refused release: %s", row.State)
		}
		return nil
	})
}

// TestCatalogReleaseQueuesTheLocationsJob: when allowed_regions changes the release supersedes an unfinished job and queues one, in the same
// transaction, and a rolled-back release leaves the first job as it was.
func TestCatalogReleaseQueuesTheLocationsJob(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	count := func(where string) int {
		var n int
		if err := db.Scan(ctx, `SELECT count(*) FROM ctrlz.admin_jobs WHERE kind = 'locations_changed' AND `+where, nil, &n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	var v int64
	global(t, ctx, worker, func(g store.GlobalTx) error {
		v = stage(t, g, "schedule")
		_, err := g.CatalogRelease(v, true)
		return err
	})
	if n := count(`state = 'queued'`); n != 1 {
		t.Fatalf("%d queued jobs after the first release", n)
	}
	global(t, ctx, worker, func(g store.GlobalTx) error {
		next := stage(t, g, "schedule")
		_, err := g.CatalogRelease(next, true)
		return err
	})
	if n, all := count(`state = 'queued'`), count(`true`); n != 1 || all != 2 {
		t.Fatalf("after the second release %d queued of %d: the first must be superseded and the second queued", n, all)
	}
	// A release that fails rolls the job back with it.
	_ = worker.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		_, err := g.CatalogRelease(v, true) // v is previous or retired by now, not staged
		return err
	})
	if all := count(`true`); all != 2 {
		t.Fatalf("a refused release left %d jobs", all)
	}
}

// TestCatalogCompensationSwapsOrMarks: the compiler's side of 6.5 over its own login, which holds U(state) and nothing else.
func TestCatalogCompensationSwapsOrMarks(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	compiler := db.Store(ctx, t, store.RoleCompiler)
	var v1, v2, v3 int64
	global(t, ctx, worker, func(g store.GlobalTx) error {
		v1 = stage(t, g, "schedule")
		if _, err := g.CatalogRelease(v1, false); err != nil {
			return err
		}
		v2 = stage(t, g, "schedule")
		if _, err := g.CatalogRelease(v2, false); err != nil {
			return err
		}
		v3 = stage(t, g, "schedule") // staged
		return nil
	})
	comp := func(bad int64) store.CatalogCompensation {
		var out store.CatalogCompensation
		global(t, ctx, compiler, func(g store.GlobalTx) error {
			if err := g.CatalogReleaseLock(); err != nil {
				return err
			}
			var err error
			out, err = g.CompilerCatalogCompensate(bad)
			return err
		})
		return out
	}
	state := func(v int64) string {
		var s string
		if err := db.Scan(ctx, `SELECT state FROM ctrlz.catalog_versions WHERE version = $1`, []any{v}, &s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	if got := comp(9999); got != store.CompensationNone {
		t.Errorf("an unknown version: %v", got)
	}
	// The bad current swaps with the previous.
	if got := comp(v2); got != store.CompensationSwapped || state(v2) != "failed" || state(v1) != "current" {
		t.Errorf("swap: %v %s %s", got, state(v2), state(v1))
	}
	// Now there is no previous: the bad current stays.
	if got := comp(v1); got != store.CompensationNone || state(v1) != "current" {
		t.Errorf("no previous: %v %s", got, state(v1))
	}
	// A staged version never was on the wire: a number taken from node reports must not fail a build in progress.
	if got := comp(v3); got != store.CompensationNone || state(v3) != "staged" {
		t.Errorf("a staged version: %v %s", got, state(v3))
	}
	// A bad version that is the previous one only becomes failed.
	global(t, ctx, worker, func(g store.GlobalTx) error {
		_, err := g.CatalogRelease(v3, false) // v1 was current, so it is previous now
		return err
	})
	if got := comp(v1); got != store.CompensationMarked || state(v1) != "failed" || state(v3) != "current" {
		t.Errorf("a previous version: %v %s %s", got, state(v1), state(v3))
	}
	// A failed one is left, and the worker stamps its retired_at, which the compiler could not.
	if got := comp(v1); got != store.CompensationNone {
		t.Errorf("a failed version again: %v", got)
	}
	global(t, ctx, worker, func(g store.GlobalTx) error {
		if row, _, _ := g.CatalogVersionGet(v1); row.RetiredAt != nil {
			t.Errorf("the compiler stamped retired_at")
		}
		if err := g.CatalogVersionStampFailed(v1); err != nil {
			return err
		}
		if row, _, _ := g.CatalogVersionGet(v1); row.RetiredAt == nil {
			t.Errorf("the worker did not stamp retired_at")
		}
		return nil
	})
	// The compiler reads and fails; it cannot stage, build or release.
	err := compiler.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		_, err := g.CatalogVersionStage(digest("k")[:16], nil, "schedule", []byte(`{}`))
		return err
	})
	if !errors.Is(err, store.ErrPermission) {
		t.Errorf("the compiler stages a version: %v", err)
	}
}

// TestCatalogVersionPurge: the rows of a retired version go, the rows of a current one never do.
func TestCatalogVersionPurge(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	hub := db.Store(ctx, t, store.RoleHub)
	var old, cur int64
	global(t, ctx, worker, func(g store.GlobalTx) error {
		old = stage(t, g, "schedule")
		cur = stage(t, g, "schedule")
		for _, v := range []int64{old, cur} {
			if err := g.CatalogFilterTableAdd(v, "ads-trackers", "strict", digest("t"), 10, 2); err != nil {
				return err
			}
			if err := g.CatalogFileAdd(v, "service", digest("s"), 5, 1); err != nil {
				return err
			}
			if err := g.CatalogRewriteAdd(v, "youtube", "www.youtube.com", "restrict.youtube.com"); err != nil {
				return err
			}
			if err := g.CatalogCommonDomainAdd(v, "example.test"); err != nil {
				return err
			}
		}
		if _, err := g.CatalogRelease(old, false); err != nil {
			return err
		}
		if _, err := g.CatalogRelease(cur, false); err != nil { // old is previous
			return err
		}
		next := stage(t, g, "schedule")
		_, err := g.CatalogRelease(next, false) // old is retired
		return err
	})
	global(t, ctx, worker, func(g store.GlobalTx) error {
		if err := g.CatalogVersionPurge(cur); !errors.Is(err, store.ErrCatalogVersionState) {
			t.Errorf("a purge of a previous version: %v", err)
		}
		due, err := g.CatalogVersionsDue(10)
		if err != nil || len(due) != 1 || due[0].Version != old || due[0].State != "retired" || due[0].RetiredAt == nil {
			t.Fatalf("due: %+v %v", due, err)
		}
		return g.CatalogVersionPurge(old)
	})
	// The hub reads what is left: the previous version's rows stay, the retired one's are gone.
	global(t, ctx, hub, func(g store.GlobalTx) error {
		if tb, err := g.CatalogTablesOf(old); err != nil || len(tb) != 0 {
			t.Errorf("tables of the purged version: %v %v", tb, err)
		}
		tb, err := g.CatalogTablesOf(cur)
		if err != nil || len(tb) != 1 || tb[0].Size != 10 || tb[0].Entries != 2 || !bytes.Equal(tb[0].Hash, digest("t")) {
			t.Errorf("tables of the kept version: %+v %v", tb, err)
		}
		fs, err := g.CatalogFilesOf(cur)
		if err != nil || len(fs) != 1 || fs[0].Kind != "service" {
			t.Errorf("files of the kept version: %+v %v", fs, err)
		}
		return nil
	})
	// A purged version whose 90 days are not over has no work left: listed, the old ones would fill the window and hide the newest.
	global(t, ctx, worker, func(g store.GlobalTx) error {
		if due, err := g.CatalogVersionsDue(10); err != nil || len(due) != 0 {
			t.Errorf("due after the purge: %+v %v", due, err)
		}
		return nil
	})
	global(t, ctx, worker, func(g store.GlobalTx) error {
		if err := g.CatalogVersionDrop(old); err != nil {
			return err
		}
		if _, ok, _ := g.CatalogVersionGet(old); ok {
			t.Errorf("the dropped version is still there")
		}
		return nil
	})
}

// TestCatalogSourcesRevisionsAndRequests: the importer's registry state through the worker, the admin's reads (no body) and asks.
func TestCatalogSourcesRevisionsAndRequests(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	admin := db.Store(ctx, t, store.RoleAdmin)
	op := uuid.MustParse(p6Operator)
	var rev1, rev2 uuid.UUID
	global(t, ctx, worker, func(g store.GlobalTx) error {
		for _, s := range [][2]string{{"base", "services"}, {"hagezi/pro", "filters"}, {"gone/one", "filters"}} {
			if err := g.CatalogSourceEnsure(s[0], s[1]); err != nil {
				return err
			}
		}
		// A second ensure keeps the switch and the state.
		if err := g.CatalogSourceEnsure("hagezi/pro", "filters"); err != nil {
			return err
		}
		if n, err := g.CatalogSourcesOff([]string{"base", "hagezi/pro"}); err != nil || n != 1 {
			t.Errorf("sources off: %d %v", n, err)
		}
		code := "parse_rate"
		if err := g.CatalogSourceChecked("hagezi/pro", "held", 3, &code, nil, false, nil); err != nil {
			return err
		}
		var err error
		note := "v1"
		rev1, err = g.CatalogRevisionInsert(store.CatalogRevisionNew{SourceID: "base", SHA256: digest("1"), UpstreamVersion: &note, Bytes: 2, Origin: "bundle", State: "accepted", Body: []byte("ab")})
		if err != nil {
			return err
		}
		rev2, err = g.CatalogRevisionInsert(store.CatalogRevisionNew{SourceID: "base", SHA256: digest("2"), Origin: "online", State: "held", Reasons: []string{"size"}})
		if err != nil {
			return err
		}
		if tries, err := g.CatalogSourceParsing("base", digest("2")); err != nil || tries != 1 {
			t.Errorf("first start: %d %v", tries, err)
		}
		if tries, err := g.CatalogSourceParsing("base", digest("2")); err != nil || tries != 2 {
			t.Errorf("second start on the same body: %d %v", tries, err)
		}
		if tries, err := g.CatalogSourceParsing("base", digest("3")); err != nil || tries != 1 {
			t.Errorf("a start on another body: %d %v", tries, err)
		}
		return g.CatalogSourceParsingClear("base")
	})
	// A failed statement aborts its transaction, so each refusal runs in a transaction of its own.
	if err := worker.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		_, err := g.CatalogRevisionInsert(store.CatalogRevisionNew{SourceID: "base", SHA256: digest("1"), Origin: "bundle", State: "previous"})
		return err
	}); !errors.Is(err, store.ErrConflict) {
		t.Errorf("the same body twice: %v", err)
	}
	global(t, ctx, worker, func(g store.GlobalTx) error {
		b, ok, err := g.CatalogRevisionBody(rev1)
		if err != nil || !ok || string(b) != "ab" {
			t.Errorf("the worker reads the body: %q %v %v", b, ok, err)
		}
		if _, ok, _ := g.CatalogRevisionBody(rev2); ok {
			t.Errorf("a revision with no body has one")
		}
		// An accept: the old accepted one leaves first, and the held one is accepted by a person.
		if ok, err := g.CatalogRevisionSetState(rev1, "previous", nil, uuid.Nil); err != nil || !ok {
			t.Fatalf("demote: %v %v", ok, err)
		}
		if ok, err := g.CatalogRevisionSetState(rev2, "accepted", []string{}, op); err != nil || !ok {
			t.Errorf("accept: %v %v", ok, err)
		}
		return nil
	})
	// The admin reads the list without the body and switches a source; it never reads a body.
	global(t, ctx, admin, func(g store.GlobalTx) error {
		revs, err := g.CatalogRevisionsOf("base", 10)
		if err != nil || len(revs) != 2 {
			t.Fatalf("revisions: %+v %v", revs, err)
		}
		for _, r := range revs {
			if r.ID == rev2 && (r.State != "accepted" || r.DecidedBy != op || r.DecidedAt == nil) {
				t.Errorf("the accepted revision: %+v", r)
			}
		}
		if ok, err := g.CatalogSourceSetEnabled("hagezi/pro", false); err != nil || !ok {
			t.Errorf("switch off: %v %v", ok, err)
		}
		srcs, err := g.CatalogSources()
		if err != nil || len(srcs) != 3 {
			t.Fatalf("sources: %+v %v", srcs, err)
		}
		for _, s := range srcs {
			switch s.ID {
			case "gone/one":
				if s.State != "off" {
					t.Errorf("a source that left the registry: %s", s.State)
				}
			case "hagezi/pro":
				if s.Enabled || s.State != "held" || s.Failures != 3 || s.LastError == nil || *s.LastError != "parse_rate" {
					t.Errorf("hagezi/pro: %+v", s)
				}
			}
		}
		return nil
	})

	if err := admin.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		_, _, err := g.CatalogRevisionBody(rev1)
		return err
	}); !errors.Is(err, store.ErrPermission) {
		t.Errorf("the admin reads a body: %v", err)
	}
	if err := admin.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		_, err := g.CatalogSourceSetEnabled("base", false)
		return err
	}); !errors.Is(err, store.ErrConstraint) {
		t.Errorf("base off: %v", err)
	}

	// Requests: the admin asks, an identical open ask is the same ask, the worker takes the oldest and answers.
	var first uuid.UUID
	global(t, ctx, admin, func(g store.GlobalTx) error {
		var created bool
		var err error
		first, created, err = g.CatalogRequestQueue("rebuild", []byte(`{}`), digest("p"), op)
		if err != nil || !created {
			t.Fatalf("queue: %v %v", created, err)
		}
		again, created, err := g.CatalogRequestQueue("rebuild", []byte(`{}`), digest("p"), op)
		if err != nil || created || again != first {
			t.Errorf("the same ask again: %v %v %v", again, created, err)
		}
		_, _, err = g.CatalogRequestQueue("restore", []byte(`{"source":"base"}`), digest("q"), op)
		return err
	})
	global(t, ctx, worker, func(g store.GlobalTx) error {
		r, ok, err := g.CatalogRequestTake()
		if err != nil || !ok || r.ID != first || r.Kind != "rebuild" {
			t.Fatalf("take: %+v %v %v", r, ok, err)
		}
		code := "nothing_to_restore"
		if done, err := g.CatalogRequestFinish(r.ID, "failed", &code); err != nil || !done {
			t.Errorf("finish: %v %v", done, err)
		}
		if done, _ := g.CatalogRequestFinish(r.ID, "done", nil); done {
			t.Errorf("a finished request finished again")
		}
		return nil
	})
	global(t, ctx, admin, func(g store.GlobalTx) error {
		r, ok, err := g.CatalogRequestGet(first)
		if err != nil || !ok || r.State != "failed" || r.Error == nil || *r.Error != "nothing_to_restore" || r.FinishedAt == nil || r.RequestedBy != op {
			t.Errorf("the answer: %+v %v %v", r, ok, err)
		}
		// With the first ended, the same ask is a new one.
		if id, created, err := g.CatalogRequestQueue("rebuild", []byte(`{}`), digest("p"), op); err != nil || !created || id == first {
			t.Errorf("the ask after the answer: %v %v %v", id, created, err)
		}
		return nil
	})
	// The worker cannot ask and the admin cannot take.
	if err := worker.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		_, _, err := g.CatalogRequestQueue("rebuild", []byte(`{}`), digest("z"), uuid.Nil)
		return err
	}); !errors.Is(err, store.ErrPermission) {
		t.Errorf("the worker asks: %v", err)
	}
	if err := admin.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		_, _, err := g.CatalogRequestTake()
		return err
	}); !errors.Is(err, store.ErrPermission) {
		t.Errorf("the admin takes: %v", err)
	}
}

// TestCatalogOverridesDomainChecksAndGeoip: the admin's overrides, the worker's checks of domains and the geoip rows with their revision.
func TestCatalogOverridesDomainChecksAndGeoip(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	admin := db.Store(ctx, t, store.RoleAdmin)
	op := uuid.MustParse(p6Operator)
	var ov uuid.UUID
	global(t, ctx, admin, func(g store.GlobalTx) error {
		var created bool
		var err error
		ov, created, err = g.CatalogOverrideAdd("service", "x-svc", "set", []byte(`{"redirect_allowed": false}`), nil, op)
		if err != nil || !created {
			t.Fatalf("add: %v %v", created, err)
		}
		if _, created, err = g.CatalogOverrideAdd("service", "x-svc", "remove", nil, nil, op); err != nil || created {
			t.Errorf("a second override of one key: %v %v", created, err)
		}
		return nil
	})
	global(t, ctx, worker, func(g store.GlobalTx) error {
		list, err := g.CatalogOverrides()
		if err != nil || len(list) != 1 || list[0].ID != ov || list[0].CreatedBy != op || list[0].Op != "set" {
			t.Errorf("overrides: %+v %v", list, err)
		}
		return nil
	})
	if err := worker.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		_, _, err := g.CatalogOverrideAdd("service", "y", "add", nil, nil, uuid.Nil)
		return err
	}); !errors.Is(err, store.ErrPermission) {
		t.Errorf("the worker overrides: %v", err)
	}
	global(t, ctx, admin, func(g store.GlobalTx) error {
		if ok, err := g.CatalogOverrideDelete(ov); err != nil || !ok {
			t.Errorf("delete: %v %v", ok, err)
		}
		return nil
	})

	// A domain that dies, comes back and is asked in turn. Each answer is its own transaction: now() is the start of one, so answers of a single
	// transaction have the same time and the order of "asked longest ago" would be the pattern's.
	check := func(pattern, state string) {
		global(t, ctx, worker, func(g store.GlobalTx) error { return g.CatalogDomainCheckSet(pattern, state) })
	}
	check("a.example.test", "dead")
	check("b.example.test", "alive")
	check("a.example.test", "alive")
	var dead, rereg *time.Time
	var st string
	if err := db.Scan(ctx, `SELECT state, dead_since, reregistered_at FROM ctrlz.catalog_domain_check WHERE pattern = 'a.example.test'`, nil, &st, &dead, &rereg); err != nil {
		t.Fatal(err)
	}
	// A domain that answers again is alive and nothing more: reregistered_at is the New Domains hit's alone (8.5).
	if st != "alive" || dead != nil || rereg != nil {
		t.Errorf("a domain that came back: %s %v %v", st, dead, rereg)
	}
	global(t, ctx, worker, func(g store.GlobalTx) error {
		due, err := g.CatalogDomainChecksDue(1)
		if err != nil || len(due) != 1 || due[0] != "b.example.test" {
			t.Errorf("the one asked longest ago: %v %v", due, err)
		}
		return nil
	})
	// A seeded pattern is unknown and never asked, so it comes first; seeding again changes none of the rows that were asked.
	global(t, ctx, worker, func(g store.GlobalTx) error {
		return g.CatalogDomainChecksSeed([]string{"c.example.test", "a.example.test"})
	})
	global(t, ctx, worker, func(g store.GlobalTx) error {
		due, err := g.CatalogDomainChecksDue(2)
		if err != nil || len(due) != 2 || due[0] != "c.example.test" || due[1] != "b.example.test" {
			t.Errorf("a seeded pattern comes first: %v %v", due, err)
		}
		return nil
	})
	var cs string
	var checked *time.Time
	if err := db.Scan(ctx, `SELECT state, checked_at FROM ctrlz.catalog_domain_check WHERE pattern = 'c.example.test'`, nil, &cs, &checked); err != nil || cs != "unknown" || checked != nil {
		t.Errorf("the seeded row: %s %v %v", cs, checked, err)
	}
	// A hit of New Domains sets reregistered_at on a pattern first seen more than 35 days ago, and on no other.
	if err := db.Exec(ctx, `UPDATE ctrlz.catalog_domain_check SET first_seen_at = now() - interval '40 days' WHERE pattern = 'a.example.test'`); err != nil {
		t.Fatal(err)
	}
	// One statement takes the whole batch: of a young pattern, one with no row and an old one, only the old one is marked, and no row is made.
	// Mutations: the age is not asked (b is marked); the batch is an upsert (nothing.example.test appears); only the first of the batch is taken
	// (a, last here, stays unmarked).
	global(t, ctx, worker, func(g store.GlobalTx) error {
		if err := g.CatalogDomainsReregistered([]string{"b.example.test", "nothing.example.test", "a.example.test"}); err != nil {
			t.Errorf("a batch of hits: %v", err)
		}
		if err := g.CatalogDomainsReregistered(nil); err != nil {
			t.Errorf("no hits: %v", err)
		}
		if err := g.CatalogDomainsReregistered(make([]string, store.MaxCatalogBatch+1)); err == nil {
			t.Error("a batch over the limit was taken")
		}
		return nil
	})
	var marked string
	if err := db.Scan(ctx, `SELECT coalesce(string_agg(pattern, ',' ORDER BY pattern), '') FROM ctrlz.catalog_domain_check WHERE reregistered_at IS NOT NULL`, nil, &marked); err != nil || marked != "a.example.test" {
		t.Errorf("marked as registered again: %q %v", marked, err)
	}
	if err := db.Scan(ctx, `SELECT reregistered_at FROM ctrlz.catalog_domain_check WHERE pattern = 'a.example.test'`, nil, &rereg); err != nil || rereg == nil {
		t.Errorf("reregistered_at after the hit: %v %v", rereg, err)
	}

	// geoip: added inactive, one active of a kind, read by the hub.
	hub := db.Store(ctx, t, store.RoleHub)
	var a, b uuid.UUID
	global(t, ctx, worker, func(g store.GlobalTx) error {
		epoch := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
		var err error
		if a, err = g.GeoipVersionAdd("country", "2026-11", digest("a"), uuid.Nil, nil); err != nil {
			return err
		}
		if b, err = g.GeoipVersionAdd("country", "2026-12", digest("b"), uuid.Nil, &epoch); err != nil {
			return err
		}
		if ok, err := g.GeoipVersionActivate(a, "country"); err != nil || !ok {
			t.Errorf("activate a: %v %v", ok, err)
		}
		if ok, err := g.GeoipVersionActivate(b, "country"); err != nil || !ok {
			t.Errorf("activate b: %v %v", ok, err)
		}
		if ok, _ := g.GeoipVersionActivate(a, "asn"); ok {
			t.Errorf("an id of another kind was activated")
		}
		return nil
	})
	global(t, ctx, hub, func(g store.GlobalTx) error {
		act, err := g.GeoipVersionsActive()
		if err != nil || len(act) != 1 || act[0].ID != b || act[0].BuildEpoch == nil {
			t.Errorf("active: %+v %v", act, err)
		}
		return nil
	})
}

// TestCatalogPublicSourcesAreTheSameForEveryTenant: the data-sources page reads one global table, which two tenants see alike and neither can write.
func TestCatalogPublicSourcesAreTheSameForEveryTenant(t *testing.T) {
	f := newFixture(t)
	worker := f.db.Store(f.ctx, t, store.RoleWorker)
	global(t, f.ctx, worker, func(g store.GlobalTx) error {
		for _, s := range [][2]string{{"hagezi/pro", "2026.1209.1"}, {"dbip", "2026-12"}, {"old/one", "1"}} {
			if err := g.CatalogPublicSourceSet(s[0], s[1]); err != nil {
				return err
			}
		}
		// The time moves only when the version does.
		if err := g.CatalogPublicSourceSet("dbip", "2026-12"); err != nil {
			return err
		}
		return g.CatalogPublicSourcesKeep([]string{"hagezi/pro", "dbip"})
	})
	tenant := f.db.Store(f.ctx, t, store.RoleTenant)
	read := func(id uuid.UUID) []store.CatalogPublicSource {
		var out []store.CatalogPublicSource
		if err := tenant.WithTenant(f.ctx, id, store.TxOpts{}, func(tx store.Tx) error {
			var err error
			out, err = tx.CatalogPublicSources()
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	a, b := read(f.A.Tenant), read(f.B.Tenant)
	if len(a) != 2 || len(b) != 2 || a[0] != b[0] || a[1] != b[1] || a[0].ID != "dbip" || a[1].ID != "hagezi/pro" {
		t.Fatalf("tenant A reads %+v, tenant B reads %+v", a, b)
	}
	// A tenant writes nothing of it.
	err := tenant.WithTenant(f.ctx, f.A.Tenant, store.TxOpts{}, func(tx store.Tx) error {
		_, err := tx.DB().Exec(tx.Context(), `INSERT INTO ctrlz.catalog_public_sources (id, version) VALUES ('x', '1')`)
		return err
	})
	if err == nil {
		t.Fatal("a tenant wrote a public source")
	}
	// The importer's own tables stay closed to a tenant.
	err = tenant.WithTenant(f.ctx, f.A.Tenant, store.TxOpts{}, func(tx store.Tx) error {
		_, err := tx.DB().Exec(tx.Context(), `SELECT 1 FROM ctrlz.catalog_revisions`)
		return err
	})
	if err == nil {
		t.Fatal("a tenant read a revision")
	}
}
