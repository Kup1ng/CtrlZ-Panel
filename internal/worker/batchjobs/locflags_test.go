package batchjobs_test

import (
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// queueFlags files a location_flags row for the profile of a tenant, the way an Endpoint route does in its own transaction.
func (f *fx) queueFlags(t *testing.T, tenant, profile uuid.UUID) {
	t.Helper()
	if err := f.tenant.WithTenant(f.ctx, tenant, store.TxOpts{}, func(tx store.Tx) error {
		return tx.LocationFlagsQueue([]uuid.UUID{profile})
	}); err != nil {
		t.Fatal(err)
	}
}

func (f *fx) flagRows(t *testing.T, tenant uuid.UUID) (n int) {
	t.Helper()
	f.scan(t, `SELECT count(*) FROM ctrlz.job_outbox WHERE kind = 'location_flags' AND tenant_id = $1`, []any{tenant}, &n)
	return n
}

func (f *fx) marks(t *testing.T, tenant, profile uuid.UUID) (n int) {
	t.Helper()
	f.scan(t, `SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1 AND aggregate_id = $2`, []any{tenant, profile}, &n)
	return n
}

// TestDrainLocationFlagsDeletesTheWorkedRowsAsTheWorkerRole runs the drain as ctrlz_worker, which holds S and D on job_outbox and no
// UPDATE: a delete that takes a row lock (SELECT ... FOR UPDATE) is refused for that role and the rows would stay forever, so every
// poll would compile the tenant again (B7-r1-2). Both tenants' rows go, and each tenant's profile is marked in its own tenant only.
func TestDrainLocationFlagsDeletesTheWorkedRowsAsTheWorkerRole(t *testing.T) {
	f := newFx(t)
	// The seed gives each profile one policy_outbox row of its own; the count below is of the marks the drain writes.
	f.exec(t, `DELETE FROM ctrlz.policy_outbox`)
	f.queueFlags(t, f.A.Tenant, f.A.Profile)
	f.queueFlags(t, f.B.Tenant, f.B.Profile)
	done, err := f.runner.DrainLocationFlags(f.ctx)
	if err != nil || done != 2 {
		t.Fatalf("worked %d rows (%v), want 2", done, err)
	}
	if a, b := f.flagRows(t, f.A.Tenant), f.flagRows(t, f.B.Tenant); a != 0 || b != 0 {
		t.Errorf("rows left after the drain: A %d, B %d", a, b)
	}
	// The seeded profile holds a location target, so it is marked for a compile, in its own tenant.
	if f.marks(t, f.A.Tenant, f.A.Profile) != 1 || f.marks(t, f.B.Tenant, f.B.Profile) != 1 {
		t.Errorf("a profile that holds a location target was not marked")
	}
	if f.marks(t, f.A.Tenant, f.B.Profile) != 0 || f.marks(t, f.B.Tenant, f.A.Profile) != 0 {
		t.Errorf("a mark crossed to the other tenant")
	}
	if done, err := f.runner.DrainLocationFlags(f.ctx); err != nil || done != 0 {
		t.Errorf("a second drain worked %d rows (%v), want none", done, err)
	}
}

// TestDrainLocationFlagsSkipsTheRowThatFails: tenant A's row fails on every poll (its mark is refused by a trigger), and it is the
// oldest row. Tenant B's row behind it is still worked and deleted, and A's row stays for the next poll (B7-r1-8).
func TestDrainLocationFlagsSkipsTheRowThatFails(t *testing.T) {
	f := newFx(t)
	f.exec(t, `DELETE FROM ctrlz.policy_outbox`) // the seed's own rows would be counted as marks
	f.exec(t, `CREATE FUNCTION ctrlz.refuse_marks_of_tenant_a() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.tenant_id = '`+f.A.Tenant.String()+`' THEN RAISE EXCEPTION 'refused for the test'; END IF;
			RETURN NEW;
		END $$`)
	f.exec(t, `CREATE TRIGGER refuse_marks BEFORE INSERT ON ctrlz.policy_outbox FOR EACH ROW EXECUTE FUNCTION ctrlz.refuse_marks_of_tenant_a()`)
	f.queueFlags(t, f.A.Tenant, f.A.Profile)
	f.queueFlags(t, f.B.Tenant, f.B.Profile)
	done, err := f.runner.DrainLocationFlags(f.ctx)
	if err == nil {
		t.Errorf("the failing row was not reported")
	}
	if done != 1 || f.flagRows(t, f.B.Tenant) != 0 || f.marks(t, f.B.Tenant, f.B.Profile) != 1 {
		t.Errorf("B's row behind the failing one: worked %d, rows left %d, marks %d", done, f.flagRows(t, f.B.Tenant), f.marks(t, f.B.Tenant, f.B.Profile))
	}
	if f.flagRows(t, f.A.Tenant) != 1 {
		t.Errorf("the failing row of A is gone, it must stay for the next poll")
	}
	f.exec(t, `DROP TRIGGER refuse_marks ON ctrlz.policy_outbox`)
	if done, err := f.runner.DrainLocationFlags(f.ctx); err != nil || done != 1 || f.flagRows(t, f.A.Tenant) != 0 {
		t.Errorf("after the fault ended: worked %d (%v), rows of A %d", done, err, f.flagRows(t, f.A.Tenant))
	}
}

// TestDrainLocationFlagsReachesRowsBehindAFullPageOfFailures: a full page (100 rows) of tenant A fails on every try and is older than
// B's row. The pass passes the failed ids on to its next read, so B's row is still worked (B7-r2-1, B7-r2-4).
func TestDrainLocationFlagsReachesRowsBehindAFullPageOfFailures(t *testing.T) {
	f := newFx(t)
	f.exec(t, `DELETE FROM ctrlz.policy_outbox`)
	f.exec(t, `CREATE FUNCTION ctrlz.refuse_marks_of_tenant_a() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.tenant_id = '`+f.A.Tenant.String()+`' THEN RAISE EXCEPTION 'refused for the test'; END IF;
			RETURN NEW;
		END $$`)
	f.exec(t, `CREATE TRIGGER refuse_marks BEFORE INSERT ON ctrlz.policy_outbox FOR EACH ROW EXECUTE FUNCTION ctrlz.refuse_marks_of_tenant_a()`)
	f.exec(t, `INSERT INTO ctrlz.job_outbox (tenant_id, kind, args, created_at)
		SELECT $1, 'location_flags', jsonb_build_object('profile_ids', jsonb_build_array($2::text)), now() - interval '1 hour' FROM generate_series(1, 100)`,
		f.A.Tenant, f.A.Profile.String())
	f.queueFlags(t, f.B.Tenant, f.B.Profile)
	done, err := f.runner.DrainLocationFlags(f.ctx)
	if err == nil {
		t.Errorf("the failing rows were not reported")
	}
	if done != 1 || f.flagRows(t, f.B.Tenant) != 0 || f.marks(t, f.B.Tenant, f.B.Profile) != 1 {
		t.Errorf("B's row behind a full page of failures: worked %d, rows left %d, marks %d", done, f.flagRows(t, f.B.Tenant), f.marks(t, f.B.Tenant, f.B.Profile))
	}
	if n := f.flagRows(t, f.A.Tenant); n != 100 {
		t.Errorf("A's failing rows: %d left, want all 100 kept for the next poll", n)
	}
}
