package app_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/importer"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// oneAnswer answers every lookup the same way and says that it was asked.
type oneAnswer struct {
	addrs []netip.Addr
	err   error
	asked chan struct{}
}

func (r oneAnswer) Lookup(context.Context, string) ([]netip.Addr, error) {
	select {
	case r.asked <- struct{}{}:
	default:
	}
	return r.addrs, r.err
}

// The states of 8.5 over real SQL: the importer's worker loop asks the one service domain, and the state, the time of the check and dead_since
// that the next pass reads are the ones the store wrote. The importer package shows the same transitions over a fake; what this adds is that
// the rows carry them from one pass to the next.
//
// Mutations, one each: dead on the first empty answer; the second empty answer, a week later, not making it dead (checked_at not written or not
// read back); dead_since moved by a later empty answer; an answer that does not end dead_since; a failed lookup written as an answer.
func TestCatalogDomainGoesDeadAndComesBackOverRealSQL(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	st := d.Store(ctx, t, store.RoleWorker)
	reg := onlineCatalogRegistry(t)
	// One service domain, so that the day's slice of one seventh is that domain.
	for _, q := range []string{
		`DELETE FROM ctrlz.catalog_service_domain`,
		`DELETE FROM ctrlz.catalog_domain_check`,
		`INSERT INTO ctrlz.catalog_service_domain (slug, pattern, kind) SELECT slug, 'gone.example', 'domain' FROM ctrlz.catalog_service ORDER BY slug LIMIT 1`,
	} {
		if err := d.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	disk, err := importer.OpenDisk(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = disk.Close() })

	holder := uuid.NewString() // one holder for every pass, so that each renews the lease the last one let go
	type row struct {
		state              string
		checked, deadSince *time.Time
	}
	read := func() row {
		t.Helper()
		var r row
		if err := d.Scan(ctx, `SELECT state, checked_at, dead_since FROM ctrlz.catalog_domain_check WHERE pattern = 'gone.example'`, nil, &r.state, &r.checked, &r.deadSince); err != nil {
			t.Fatalf("read the check row: %v", err)
		}
		return r
	}
	// pass ages the row past the week of 8.5 and runs one pass of the loop with a resolver that answers as told. It returns once the pass has
	// asked and, when the answer is one to write, has written it.
	pass := func(addrs []netip.Addr, lookupErr error) row {
		t.Helper()
		if err := d.Exec(ctx, `UPDATE ctrlz.catalog_domain_check SET checked_at = checked_at - interval '7 days 1 hour', dead_since = dead_since - interval '7 days 1 hour'`); err != nil {
			t.Fatal(err)
		}
		var before *time.Time
		if err := d.Scan(ctx, `SELECT (SELECT checked_at FROM ctrlz.catalog_domain_check WHERE pattern = 'gone.example')`, nil, &before); err != nil {
			t.Fatal(err)
		}
		res := oneAnswer{addrs: addrs, err: lookupErr, asked: make(chan struct{}, 1)}
		cat, err := importer.New(importer.Config{DB: importer.PG{S: st}, Reg: reg, Disk: disk, Holder: holder, Resolver: res, Now: appclock.Now})
		if err != nil {
			t.Fatal(err)
		}
		loop, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = cat.RunChecks(loop)
		}()
		defer func() { stop(); <-done }()
		testwait.Receive(t, res.asked, 30*time.Second, "the pass to ask the domain")
		var now row
		wrote := func() bool {
			now = read()
			return now.checked != nil && (before == nil || !now.checked.Equal(*before))
		}
		if lookupErr != nil {
			// Nothing is to be written; a write would follow the lookup at once.
			if testwait.Holds(2*time.Second, 100*time.Millisecond, wrote) {
				t.Fatalf("a failed lookup was written as an answer: %+v", now)
			}
			return now
		}
		testwait.UntilEvery(t, 30*time.Second, 100*time.Millisecond, "the pass to write its answer", wrote)
		return now
	}
	alive := []netip.Addr{netip.MustParseAddr("192.0.2.1")}

	first := pass(nil, nil)
	if first.state != "unknown" || first.deadSince != nil {
		t.Fatalf("the first empty answer: %+v", first)
	}
	second := pass(nil, nil)
	if second.state != "dead" || second.deadSince == nil {
		t.Fatalf("the second empty answer, a week later: %+v", second)
	}
	third := pass(nil, nil)
	if want := second.deadSince.Add(-7*24*time.Hour - time.Hour); third.state != "dead" || third.deadSince == nil || !third.deadSince.Equal(want) {
		t.Fatalf("still empty: %+v, want dead since %v", third, want)
	}
	failed := pass(nil, errors.New("timeout"))
	if failed.state != "dead" || failed.checked == nil || failed.checked.After(third.checked.Add(-7*24*time.Hour)) {
		t.Fatalf("a failed lookup changed the row: %+v after %+v", failed, third)
	}
	back := pass(alive, nil)
	if back.state != "alive" || back.deadSince != nil {
		t.Fatalf("an answer: %+v", back)
	}
}
