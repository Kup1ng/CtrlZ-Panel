package store_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// T-157 (P6G4, p6-catalog 6.8 item 4): a `previous` row that is judged again takes the new counts and the new sample in the one transaction of the install.
// The importer tests run these two statements on a fake database; this one runs them on Postgres, where the NULL sample and the size check live.
// Container test: it runs on GitHub (D69).
//
// Mutations: CatalogRevisionSampleSet that wrote an empty document where nil is given (sample IS NULL fails); a statement that left the column alone for a
// nil value; the size check dropped from the migration (the 70,000-byte sample is stored); CountsSet and SampleSet in one transaction made to share a failed
// statement (the later read of the counts fails).
func TestCatalogRevisionCountsAndSampleAreReplacedOnAPreviousRow(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	op := uuid.MustParse(p6Operator)
	var rev uuid.UUID
	global(t, ctx, worker, func(g store.GlobalTx) error {
		if err := g.CatalogSourceEnsure("bootmortis", "services"); err != nil {
			return err
		}
		var err error
		rev, err = g.CatalogRevisionInsert(store.CatalogRevisionNew{SourceID: "bootmortis", SHA256: digest("prev"), Origin: "online", State: "held", Bytes: 2,
			Counts: []byte(`{"entries":10,"leaves":3}`), Sample: []byte(`{"added":["old-hold.com"],"removed":["old-gone.com"]}`), Reasons: []string{"churn"}})
		if err != nil {
			return err
		}
		if ok, err := g.CatalogRevisionSetState(rev, "accepted", nil, op); err != nil || !ok {
			t.Fatalf("accept: %v %v", ok, err)
		}
		ok, err := g.CatalogRevisionSetState(rev, "previous", nil, uuid.Nil)
		if err != nil || !ok {
			t.Fatalf("previous: %v %v", ok, err)
		}
		return nil
	})

	// The re-judge: counts first, then the NULL sample of an uncompared hold, as install() does.
	global(t, ctx, worker, func(g store.GlobalTx) error {
		if err := g.CatalogRevisionCountsSet(rev, []byte(`{"entries":10,"lacks":4}`)); err != nil {
			return err
		}
		return g.CatalogRevisionSampleSet(rev, nil)
	})
	var lacks string
	var hasLeaves, sampleNull bool
	if err := db.Scan(ctx, `SELECT counts->>'lacks', counts ? 'leaves', sample IS NULL FROM ctrlz.catalog_revisions WHERE id = $1`, []any{rev}, &lacks, &hasLeaves, &sampleNull); err != nil {
		t.Fatal(err)
	}
	if lacks != "4" || hasLeaves {
		t.Errorf("counts after the re-judge: lacks %q, leaves kept %v; want 4 and the old keys gone", lacks, hasLeaves)
	}
	if !sampleNull {
		t.Error("the sample of an uncompared re-hold is not NULL")
	}

	// A sample under the 64 KiB check is stored; one above it is refused by the column and leaves the row as it was.
	big := func(n int) []byte { return []byte(`{"added":["` + strings.Repeat("x", n) + `"]}`) }
	global(t, ctx, worker, func(g store.GlobalTx) error { return g.CatalogRevisionSampleSet(rev, big(60*1024)) })
	var size int
	if err := db.Scan(ctx, `SELECT octet_length(sample::text) FROM ctrlz.catalog_revisions WHERE id = $1`, []any{rev}, &size); err != nil || size < 60*1024 {
		t.Fatalf("a 60 KiB sample: stored size %d %v", size, err)
	}
	err := worker.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error { return g.CatalogRevisionSampleSet(rev, big(70*1024)) })
	// The store drops the constraint name on purpose (sanitize keeps the class and the SQLSTATE), so the check is read as ErrConstraint and 23514.
	// Fails if the size CHECK is dropped from the migration (err is nil) or the write is refused for another reason.
	if !errors.Is(err, store.ErrConstraint) || !strings.Contains(err.Error(), "SQLSTATE 23514") {
		t.Fatalf("a 70 KiB sample: %v, want a check violation (ErrConstraint, SQLSTATE 23514)", err)
	}
	if err := db.Scan(ctx, `SELECT octet_length(sample::text) FROM ctrlz.catalog_revisions WHERE id = $1`, []any{rev}, &size); err != nil || size >= 64*1024 {
		t.Errorf("the refused sample changed the row: size %d %v", size, err)
	}
}
