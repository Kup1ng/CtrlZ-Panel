package store_test

import (
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/credstate"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// TestAdminUserResetEdge is the database half of the edge credstate.UserAdminReset (p7-admin-ops 5.3): the password kind of
// ctrlz_fn.admin_user_reset, run from a row in each state with a TOTP behind it (the one condition besides the state that lets it go through),
// compared with credstate.Edges. A refused reset moves no column; an accepted one ends in the state the table names. Both tenants' users are put
// in the same state so a leak between tenants shows, and the user of tenant B is not reachable from tenant A's transaction.
func TestAdminUserResetEdge(t *testing.T) {
	f := newFixture(t)
	admin := f.db.Store(f.ctx, t, store.RoleAdmin)
	tenant := f.db.Store(f.ctx, t, store.RoleTenant)
	super := f.superConn(t)

	rows := []struct {
		name  string
		state credstate.State
		set   string
	}{
		{"live", credstate.OneTimeLive, "must_reset = true, password_expires_at = now() + interval '1 hour'"},
		{"expired", credstate.OneTimeExpired, "must_reset = true, password_expires_at = now() - interval '1 minute'"},
		{"ready", credstate.Ready, "must_reset = false, password_expires_at = NULL"},
	}
	stateOf := func(user, tn uuid.UUID) credstate.State {
		var st credstate.State
		f.inTenant(t, tenant, tn, func(tx store.Tx) {
			u, ok, err := tx.User(user)
			if err != nil || !ok {
				t.Fatal(ok, err)
			}
			st = u.State
		})
		return st
	}
	edge := credstate.Edges()[credstate.UserAdminReset]
	for _, row := range rows {
		for _, withTOTP := range []bool{true, false} {
			for _, u := range []uuid.UUID{f.A.User, f.B.User} {
				if _, err := super.Exec(f.ctx, "DELETE FROM ctrlz.webauthn_credentials WHERE user_id = $1", u); err != nil {
					t.Fatal(err)
				}
				second := "totp_enabled_at = NULL, totp_secret_ct = NULL"
				if withTOTP {
					second = "totp_enabled_at = now(), totp_secret_ct = 'ct'"
				}
				if _, err := super.Exec(f.ctx, "UPDATE ctrlz.users SET "+second+", enforce_passkey = false, "+row.set+" WHERE id = $1", u); err != nil {
					t.Fatal(err)
				}
			}
			if got := stateOf(f.A.User, f.A.Tenant); got != row.state {
				t.Fatalf("%s: credential_state says %s", row.name, got)
			}
			var outcome string
			if err := admin.WithTenant(f.ctx, f.A.Tenant, store.TxOpts{}, func(tx store.Tx) error {
				r, err := tx.AdminUserReset(f.A.User, "password", secret.New("otp-admin-reset"))
				outcome = r.Outcome
				return err
			}); err != nil {
				t.Fatal(err)
			}
			after := stateOf(f.A.User, f.A.Tenant)
			// The state is not the only condition: a user with no TOTP behind the password goes through AUTH 10.7's re-issue (an admin-issued
			// password) or Forgot Password (the user's own), never this function.
			want := withTOTP && edge.From[row.state]
			if (outcome == "ok") != want {
				t.Errorf("reset from %s (TOTP %v): outcome %q, the table says %v", row.name, withTOTP, outcome, want)
			}
			if outcome == "ok" && !contains(edge.To[row.state], after) {
				t.Errorf("reset from %s ended in %s, the table allows %v", row.name, after, edge.To[row.state])
			}
			if outcome != "ok" && after != row.state {
				t.Errorf("a refused reset from %s (%s) moved the row to %s", row.name, outcome, after)
			}
			if got := stateOf(f.B.User, f.B.Tenant); got != row.state {
				t.Errorf("tenant B's user moved from %s to %s when tenant A's was reset", row.state, got)
			}
			// Tenant A's transaction cannot name tenant B's user.
			if err := admin.WithTenant(f.ctx, f.A.Tenant, store.TxOpts{}, func(tx store.Tx) error {
				r, err := tx.AdminUserReset(f.B.User, "password", secret.New("hijack"))
				if err != nil || r.Outcome != "not_found" {
					t.Errorf("a reset of tenant B's user from tenant A's transaction: %+v %v", r, err)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if got := stateOf(f.B.User, f.B.Tenant); got != row.state {
				t.Errorf("tenant B's user moved from %s to %s", row.state, got)
			}
			if _, err := super.Exec(f.ctx, "DELETE FROM ctrlz.user_resets WHERE user_id = ANY($1)", []uuid.UUID{f.A.User, f.B.User}); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestAdminTenantStatementsAreTenantScoped: the admin has a SELECT policy over every tenant on the tables the support page reads, so each
// statement of the admin's tenant transaction names the tenant itself. A child id of tenant B named from tenant A's transaction finds nothing,
// and B is as it was.
func TestAdminTenantStatementsAreTenantScoped(t *testing.T) {
	f := newFixture(t)
	admin := f.db.Store(f.ctx, t, store.RoleAdmin)
	super := f.superConn(t)
	if _, err := super.Exec(f.ctx, `UPDATE ctrlz.profiles SET lock_state = 'locked', lock_password_hash = 'h', locked_at = now() WHERE tenant_id = ANY($1)`,
		[]uuid.UUID{f.A.Tenant, f.B.Tenant}); err != nil {
		t.Fatal(err)
	}
	// The hold is a transaction of its own: a transaction takes its rows in the order of internal/lockrank (profiles before endpoints) and the
	// checker counts a statement that finds no row, so a hold followed by an unlock in one transaction is a violation the routes never commit.
	if err := admin.WithTenant(f.ctx, f.A.Tenant, store.TxOpts{}, func(tx store.Tx) error {
		if _, found, err := tx.AdminEndpointHold(f.B.Endpoint, true); err != nil || found {
			t.Errorf("hold of tenant B's Endpoint from tenant A: found %v, %v", found, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := admin.WithTenant(f.ctx, f.A.Tenant, store.TxOpts{}, func(tx store.Tx) error {
		if _, found, err := tx.AdminProfileUnlock(f.B.Profile); err != nil || found {
			t.Errorf("unlock of tenant B's profile from tenant A: found %v, %v", found, err)
		}
		if exists, err := tx.AdminProfileExists(f.B.Profile); err != nil || exists {
			t.Errorf("tenant B's profile exists for tenant A: %v %v", exists, err)
		}
		eps, err := tx.AdminEndpoints()
		if err != nil || len(eps) != 1 || eps[0].ID != f.A.Endpoint {
			t.Errorf("the Endpoints of tenant A: %+v %v", eps, err)
		}
		claims, err := tx.AdminClaims()
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range claims {
			if c.ID == f.B.Claim {
				t.Error("tenant A reads tenant B's claim")
			}
		}
		locked, err := tx.AdminLockedProfiles()
		if err != nil || len(locked) == 0 {
			t.Fatalf("locked profiles of tenant A: %+v %v", locked, err)
		}
		for _, p := range locked {
			if p.ID == f.B.Profile || p.ID == f.B.Profile2 {
				t.Error("tenant A reads tenant B's locked profile")
			}
		}
		evs, err := tx.AdminEvents()
		if err != nil || len(evs) != 1 {
			t.Errorf("the events of tenant A: %d %v", len(evs), err)
		}
		if owner, ok, err := tx.AccountOwner(); err != nil || !ok || owner.ID != f.A.User {
			t.Errorf("the owner of tenant A: %+v %v %v", owner, ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var held bool
	var state string
	if err := super.QueryRow(f.ctx, `SELECT (SELECT admin_hold FROM ctrlz.endpoints WHERE id = $1), (SELECT lock_state FROM ctrlz.profiles WHERE id = $2)`, f.B.Endpoint, f.B.Profile).Scan(&held, &state); err != nil {
		t.Fatal(err)
	}
	if held || state != "locked" {
		t.Errorf("tenant B was changed from tenant A's transaction: hold %v, lock %s", held, state)
	}
}

// TestAdminSuspendMovesOnlyFromItsState: the UPDATEs are guarded by the state they leave, so a second call changes nothing, and the tenant of
// the transaction is the only one that moves.
func TestAdminSuspendMovesOnlyFromItsState(t *testing.T) {
	f := newFixture(t)
	admin := f.db.Store(f.ctx, t, store.RoleAdmin)
	if err := admin.WithTenant(f.ctx, f.A.Tenant, store.TxOpts{}, func(tx store.Tx) error {
		if moved, err := tx.AdminActivate(); err != nil || moved {
			t.Errorf("activate of an active tenant: %v %v", moved, err)
		}
		if moved, err := tx.AdminSuspend(true); err != nil || !moved {
			t.Errorf("suspend of an active tenant: %v %v", moved, err)
		}
		if moved, err := tx.AdminSuspend(true); err != nil || moved {
			t.Errorf("a second suspend: %v %v", moved, err)
		}
		s, ok, err := tx.AdminTenantStatus()
		if err != nil || !ok || s != "suspended" {
			t.Errorf("status %q %v %v", s, ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var b string
	if err := f.superConn(t).QueryRow(f.ctx, `SELECT status FROM ctrlz.tenants WHERE id = $1`, f.B.Tenant).Scan(&b); err != nil || b != "active" {
		t.Errorf("tenant B is %q (%v) after tenant A was suspended", b, err)
	}
}

// TestAdminUsersPageAndInvites: the filters of the list, its three orders with a keyset cursor, and the state filter of the invites.
func TestAdminUsersPageAndInvites(t *testing.T) {
	f := newFixture(t)
	admin := f.db.Store(f.ctx, t, store.RoleAdmin)
	super := f.superConn(t)
	if _, err := super.Exec(f.ctx, `UPDATE ctrlz.tenants SET status = 'suspended', admin_hold = true WHERE id = $1`, f.A.Tenant); err != nil {
		t.Fatal(err)
	}
	// Two distinct login times, so the page order of the login sort is asserted and not only that the rows differ.
	for user, ago := range map[uuid.UUID]string{f.A.User: "1 hour", f.B.User: "2 hours"} {
		if _, err := super.Exec(f.ctx, `UPDATE ctrlz.users SET last_login_at = now() - $2::interval WHERE id = $1`, user, ago); err != nil {
			t.Fatal(err)
		}
	}
	if err := admin.WithGlobal(f.ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) error {
		rows, err := g.AdminUsersPage(store.AdminUsersQuery{Status: "suspended", Limit: 10})
		if err != nil || len(rows) != 1 || rows[0].TenantID != f.A.Tenant || !rows[0].AdminHold {
			t.Errorf("suspended: %+v %v", rows, err)
		}
		rows, err = g.AdminUsersPage(store.AdminUsersQuery{Held: true, Limit: 10})
		if err != nil || len(rows) != 1 || rows[0].TenantID != f.A.Tenant {
			t.Errorf("held: %+v %v", rows, err)
		}
		rows, err = g.AdminUsersPage(store.AdminUsersQuery{ID: f.B.Tenant, Limit: 10})
		if err != nil || len(rows) != 1 || rows[0].UserID != f.B.User || rows[0].EndpointCount != 1 || rows[0].ProfileCount != 2 {
			t.Errorf("by tenant id: %+v %v", rows, err)
		}
		for _, sort := range []string{"created_desc", "created_asc"} {
			one, err := g.AdminUsersPage(store.AdminUsersQuery{Sort: sort, Limit: 1})
			if err != nil || len(one) != 1 {
				t.Fatalf("%s: %+v %v", sort, one, err)
			}
			next, err := g.AdminUsersPage(store.AdminUsersQuery{Sort: sort, After: one[0].UserID, Limit: 1})
			if err != nil || len(next) != 1 || next[0].UserID == one[0].UserID {
				t.Errorf("%s: the cursor did not continue the list: %+v %v", sort, next, err)
			}
		}
		// The login order keys on (last_login_at, id) and the cursor carries the time (P7B2-r2-3): the first page holds the later login, the
		// second, asked with AfterLogin, the earlier one. A query that dropped $9 would compare against -infinity and return nothing.
		first, err := g.AdminUsersPage(store.AdminUsersQuery{Sort: "last_login_desc", Limit: 1})
		if err != nil || len(first) != 1 || first[0].UserID != f.A.User || first[0].LastLoginAt == nil {
			t.Fatalf("last_login_desc, first page: %+v %v", first, err)
		}
		second, err := g.AdminUsersPage(store.AdminUsersQuery{Sort: "last_login_desc", After: first[0].UserID, AfterLogin: first[0].LastLoginAt, Limit: 1})
		if err != nil || len(second) != 1 || second[0].UserID != f.B.User {
			t.Errorf("last_login_desc, second page: %+v %v", second, err)
		}
		if rest, err := g.AdminUsersPage(store.AdminUsersQuery{Sort: "last_login_desc", After: second[0].UserID, AfterLogin: second[0].LastLoginAt, Limit: 1}); err != nil || len(rest) != 0 {
			t.Errorf("last_login_desc, past the last row: %+v %v", rest, err)
		}
		if rows, err = g.AdminUsersPage(store.AdminUsersQuery{Plan: uuid.New(), Limit: 10}); err != nil || len(rows) != 0 {
			t.Errorf("an unknown plan: %+v %v", rows, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := admin.WithGlobal(f.ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		id, err := g.InviteCreate(store.NewInvite{TokenHash: []byte("0123456789abcdef0123456789abcdef"), Phone: "+989125550001", Locale: "fa", TTL: 3600e9})
		if err != nil {
			return err
		}
		pending, err := g.InvitesPage("pending", uuid.Nil, 10)
		if err != nil || len(pending) != 1 || pending[0].ID != id || pending[0].AcceptedTenantID != uuid.Nil {
			t.Errorf("pending: %+v %v", pending, err)
		}
		phone, locale, found, err := g.InviteRenewTake(id)
		if err != nil || !found || phone != "+989125550001" || locale != "fa" {
			t.Errorf("take: %q %q %v %v", phone, locale, found, err)
		}
		if _, _, found, _ := g.InviteRenewTake(id); found {
			t.Error("an invite was taken twice")
		}
		if exists, err := g.InviteExists(id); err != nil || !exists {
			t.Errorf("exists: %v %v", exists, err)
		}
		if revoked, err := g.InvitesPage("revoked", uuid.Nil, 10); err != nil || len(revoked) != 1 {
			t.Errorf("revoked: %+v %v", revoked, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
