package catalogtest_test

import (
	"testing"

	"github.com/google/uuid"
)

// The tests in this file belong to the fourth round of the P0 gate review. As in
// the files before it, each one fails against the database as it was, or, for
// a finding that was only a gap in the tests, against the mutant it names.

// TestProfile1DeleteDoesNotDeadlockWithAnIDOrderWriter: a statement that locks
// several clients of one tenant locks them in id order, and promote_profile2
// follows the same rule. The rows are stored in the opposite order, so a lock
// taken in table order is the other order. The writer holds the lower id,
// the delete starts and waits for it, then the writer takes the higher id and
// commits. If the delete had taken the higher id first, each would hold the row
// the other wants and one of them would die with 40P01.
func TestProfile1DeleteDoesNotDeadlockWithAnIDOrderWriter(t *testing.T) {
	l := newClaimLab(t)
	A := l.A
	hi := uuid.MustParse("00000000-0000-7000-8000-00000000c1f2")
	lo := uuid.MustParse("00000000-0000-7000-8000-00000000c1f1")

	// Nothing else may hold Profile 1 (RESTRICT).
	l.exec("DELETE FROM ctrlz.schedule_windows WHERE tenant_id = $1", A.Tenant)
	l.exec("UPDATE ctrlz.endpoints SET profile_id = $2, profile2_id = NULL WHERE tenant_id = $1", A.Tenant, A.Profile2)
	l.exec("DELETE FROM ctrlz.clients WHERE tenant_id = $1", A.Tenant)
	// The higher id is stored first: the heap order is not the id order.
	for _, c := range []struct {
		id    uuid.UUID
		label string
	}{{hi, "hi"}, {lo, "lo"}} {
		l.exec("INSERT INTO ctrlz.clients (tenant_id, id, endpoint_id, label, profile_id, profile2_id) VALUES ($1, $2, $3, $4, $5, $6)",
			A.Tenant, c.id, A.Endpoint, c.label, A.Profile, A.Profile2)
	}

	const touch = "UPDATE ctrlz.clients SET last_seen_at = now() WHERE tenant_id = $1 AND id = $2"
	w, _ := l.rawTx("hub", A.Tenant)
	if _, err := w.Exec(l.h.ctx, touch, A.Tenant, lo); err != nil {
		t.Fatalf("the writer's first row: %v", err)
	}
	pid, result := l.inBackground("tenant", A.Tenant,
		"WITH d AS (DELETE FROM ctrlz.profiles WHERE id = $1 RETURNING 1) SELECT count(*)::text FROM d", A.Profile)
	l.waitForLock(pid)
	if _, err := w.Exec(l.h.ctx, touch, A.Tenant, hi); err != nil {
		t.Fatalf("the writer's second row, while the delete of Profile 1 waits: %v", err)
	}
	if err := w.Commit(l.h.ctx); err != nil {
		t.Fatal(err)
	}
	l.want("the delete of Profile 1 beside a writer in id order", l.await(result), "1")

	var n int
	if err := l.h.super.QueryRow(l.h.ctx, "SELECT count(*) FROM ctrlz.clients WHERE tenant_id = $1 AND profile_id = $2 AND profile2_id IS NULL", A.Tenant, A.Profile2).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("%d clients were promoted to Profile 2, want both", n)
	}
}

// heldClaims counts the claims of a tenant that are not released.
func (l *claimLab) heldClaims(tenant uuid.UUID) (n int) {
	l.t.Helper()
	if err := l.h.super.QueryRow(l.h.ctx, "SELECT count(*) FROM ctrlz.ip_claims WHERE tenant_id = $1 AND state <> 'released'", tenant).Scan(&n); err != nil {
		l.t.Fatal(err)
	}
	return n
}
