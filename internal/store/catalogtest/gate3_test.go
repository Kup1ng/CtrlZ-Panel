package catalogtest_test

import (
	"testing"

	"github.com/google/uuid"
)

// The tests in this file belong to the third round of the P0 gate review. As in
// the two files before it, each one fails against the database as it was, or,
// for a finding that was only a gap in the tests, against the mutant it names.

// TestProfile1DeleteRacesAClientUpdate (DT1): deleting a Profile 1 promotes the
// Profile 2 of the clients that used it, and the promotion has to see a client
// row that another transaction has just changed. T3 changes the client's
// Profile 2 to C and has not committed; T1 deletes Profile 1 and waits on the
// client row. When T3 commits, the update of T1 must run against what T3
// committed, or it skips the client (its Profile 2 no longer matches the row it
// read) and the foreign key's SET NULL leaves (NULL, C), which the table
// refuses.
func TestProfile1DeleteRacesAClientUpdate(t *testing.T) {
	c := uuid.MustParse("00000000-0000-7000-8000-00000000a0d3")
	cases := []struct {
		name string
		// role and sql are the other transaction's change of the client; made says
		// that it creates profile C in the same transaction.
		role, sql string
		made      bool
		// single starts the client with Profile 1 only, which is the commonest
		// client: the lock has to cover it, because the other transaction is
		// about to give it a Profile 2.
		single bool
		// wantP1 says which profile the client holds afterwards; Profile 2 is
		// NULL in every case.
		wantP1 func(l *claimLab) uuid.UUID
	}{
		{"a move to an old profile", "tenant", "UPDATE ctrlz.clients SET profile2_id = $2 WHERE tenant_id = $1", false, false, func(*claimLab) uuid.UUID { return c }},
		{"a move to a profile made in the same transaction", "tenant", "UPDATE ctrlz.clients SET profile2_id = $2 WHERE tenant_id = $1", true, false, func(*claimLab) uuid.UUID { return c }},
		{"an update that leaves Profile 2 alone", "hub", "UPDATE ctrlz.clients SET last_seen_at = now() WHERE tenant_id = $1 AND $2::uuid IS NOT NULL", false, false, func(l *claimLab) uuid.UUID { return l.A.Profile2 }},
		{"a client with no Profile 2 that is given one", "tenant", "UPDATE ctrlz.clients SET profile2_id = $2 WHERE tenant_id = $1", false, true, func(*claimLab) uuid.UUID { return c }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := newClaimLab(t)
			A := l.A
			// Nothing else may hold Profile 1 (RESTRICT).
			l.exec("DELETE FROM ctrlz.schedule_windows WHERE tenant_id = $1", A.Tenant)
			l.exec("UPDATE ctrlz.endpoints SET profile_id = $2, profile2_id = NULL WHERE tenant_id = $1", A.Tenant, A.Profile2)
			if tc.single {
				l.exec("UPDATE ctrlz.clients SET profile2_id = NULL WHERE tenant_id = $1", A.Tenant)
			}
			if !tc.made {
				l.exec("INSERT INTO ctrlz.profiles (tenant_id, id, name) VALUES ($1, $2, 'three')", A.Tenant, c)
			}

			t3, _ := l.rawTx(tc.role, A.Tenant)
			if tc.made {
				if _, err := t3.Exec(l.h.ctx, "INSERT INTO ctrlz.profiles (tenant_id, id, name) VALUES ($1, $2, 'three')", A.Tenant, c); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := t3.Exec(l.h.ctx, tc.sql, A.Tenant, c); err != nil {
				t.Fatalf("the other transaction's change: %v", err)
			}
			pid, result := l.inBackground("tenant", A.Tenant,
				"WITH d AS (DELETE FROM ctrlz.profiles WHERE id = $1 RETURNING 1) SELECT count(*)::text FROM d", A.Profile)
			l.waitForLock(pid)
			if err := t3.Commit(l.h.ctx); err != nil {
				t.Fatal(err)
			}
			l.want("the delete of Profile 1 after the other transaction committed", l.await(result), "1")

			var p1, p2 *uuid.UUID
			if err := l.h.super.QueryRow(l.h.ctx, "SELECT profile_id, profile2_id FROM ctrlz.clients WHERE tenant_id = $1", A.Tenant).Scan(&p1, &p2); err != nil {
				t.Fatal(err)
			}
			if p1 == nil || *p1 != tc.wantP1(l) || p2 != nil {
				t.Errorf("the client afterwards: profile %v profile2 %v, want %s and none", p1, p2, tc.wantP1(l))
			}
		})
	}
}

// liveChallenges counts a tenant's proof challenges whose expiry is still ahead.
func (l *claimLab) liveChallenges(who uuid.UUID) (n int) {
	l.t.Helper()
	if err := l.h.super.QueryRow(l.h.ctx, "SELECT count(*) FROM ctrlz.ip_proof_challenges WHERE tenant_id = $1 AND expires_at > now()", who).Scan(&n); err != nil {
		l.t.Fatal(err)
	}
	return n
}
