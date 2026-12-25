package catalogtest_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/migrate"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// TestP8PurgeInvitesByNumber (ADMIN-API-2, migration 0191): the run of worker_purge_tenant_traces for an account that is ready leaves no
// invite of its own with a clear number, whatever became of the link, and leaves alone what is not its own: the other account's rows, and a
// link for a number the account has given up that still opens and was made while the account existed (maybe a later invitation, to whoever
// has the number now).
//
// Each name below says what its row is. It fails when the function goes back to accepted_tenant_id alone (the b- rows stay), when the
// exception for a later open link applies to the numbers the account holds now as well (b-open-later stays: no link can be made for a held
// number, so this one was made before the account took it), when it forgets the number the account registered with (the b-old rows stay),
// when it deletes the given-up number without asking whether the link still opens or when it was made (next-person-old-number goes), and
// when it deletes another account's accepted row (a-registered-old goes). An account that is not ready loses nothing and is answered -1,
// which keeps the job from purging it (PERASE-S1-2): it fails when the function answers 0 again.
func TestP8PurgeInvitesByNumber(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a, b := h.A.Tenant.String(), h.B.Tenant.String()
	// The number B holds, the one it registered with before a change of number, and A's number.
	now := fmt.Sprintf(`(SELECT phone_e164 FROM ctrlz.users WHERE tenant_id = '%s' ORDER BY id LIMIT 1)`, b)
	const old = `'+989150000001'`
	other := fmt.Sprintf(`(SELECT phone_e164 FROM ctrlz.users WHERE tenant_id = '%s' ORDER BY id LIMIT 1)`, a)
	// invite is one row. made is relative to the creation of tenant owner; accepted is a tenant id or empty.
	var labels []string
	var rows []string
	invite := func(label, phone, owner, made, ends string, used, revoked bool, accepted string) {
		stamp := func(set bool) string {
			if set {
				return "now()"
			}
			return "NULL"
		}
		by := "NULL"
		if accepted != "" {
			by = "'" + accepted + "'"
		}
		labels = append(labels, "'"+label+"'")
		rows = append(rows, fmt.Sprintf(`INSERT INTO ctrlz.invites (token_hash, phone_e164, created_at, expires_at, used_at, revoked_at, accepted_tenant_id)
			SELECT sha256(convert_to('p8-%s', 'UTF8')), %s, t.created_at + interval '%s', now() + interval '%s', %s, %s, %s FROM ctrlz.tenants t WHERE t.id = '%s'`,
			label, phone, made, ends, stamp(used), stamp(revoked), by, owner))
	}
	const before, after, open, over = "-1 hour", "1 second", "30 days", "-1 minute"

	// B's own, all of which go.
	invite("b-registered-old", old, b, before, open, true, false, b)
	invite("b-renewed", now, b, before, open, false, true, "")
	invite("b-revoked-later", now, b, after, open, false, true, "")
	invite("b-expired", now, b, after, over, false, false, "")
	invite("b-never-used", now, b, before, open, false, false, "")
	invite("b-used-by-no-account", now, b, after, open, true, false, "")
	invite("b-old-revoked", old, b, before, open, false, true, "")
	invite("b-old-never-used", old, b, before, open, false, false, "")
	invite("b-open-later", now, b, after, open, false, false, "")
	// Not B's, all of which stay.
	invite("next-person-old-number", old, b, after, open, false, false, "")
	invite("a-registered-old", old, a, before, open, true, false, a)
	invite("a-registered", other, a, before, open, true, false, a)
	invite("a-renewed", other, a, before, open, false, true, "")
	invite("a-never-used", other, a, before, open, false, false, "")
	invite("stranger-revoked", `'+989150000009'`, b, before, open, false, true, "")

	ready := fmt.Sprintf(`UPDATE ctrlz.tenants SET status = 'deleting' WHERE id = '%[1]s'; UPDATE ctrlz.tenants SET deleted_at = now() - interval '8 days', purge_seq = 7 WHERE id = '%[1]s'`, b)
	arrange := append([]string{ready}, rows...)
	there := fmt.Sprintf(`SELECT string_agg(l, ' ' ORDER BY l) FROM unnest(ARRAY[%s]) AS l
		WHERE EXISTS (SELECT 1 FROM ctrlz.invites i WHERE i.token_hash = sha256(convert_to('p8-' || l, 'UTF8')))`, strings.Join(labels, ", "))
	call := `SELECT ctrlz_fn.worker_purge_tenant_traces('` + b + `')`

	const all = "a-never-used a-registered a-registered-old a-renewed b-expired b-never-used b-old-never-used b-old-revoked b-open-later " +
		"b-registered-old b-renewed b-revoked-later b-used-by-no-account next-person-old-number stranger-revoked"
	got, code := h.p5Then("worker", nil, `SELECT 1`, there, arrange...)
	wantVal(t, "the seed", got, code, all, "")
	got, code = h.p5Then("worker", nil, call, there, arrange...)
	wantVal(t, "after the run for B", got, code, "a-never-used a-registered a-registered-old a-renewed next-person-old-number stranger-revoked", "")

	held := append(append([]string{}, arrange...), `UPDATE ctrlz.tenants SET admin_hold = true WHERE id = '`+b+`'`)
	got, code = h.p5Run("worker", nil, held, call)
	wantVal(t, "the answer for a held account", got, code, "-1", "")
	got, code = h.p5Then("worker", nil, call, there, held...)
	wantVal(t, "a held account loses nothing", got, code, all, "")

	// The tenant and its users are gone, and no run came before. What names the id goes, and with it, by the number of that accepted
	// invite, a link that opens nothing (b-old-revoked). A link that still opens stays, since the account's creation time is not known any
	// more. In the product a run always comes first and has taken the accepted invite, so the one after the purge knows no number at all.
	gone := append(append([]string{}, arrange...), `DELETE FROM ctrlz.tenants WHERE id = '`+b+`'`)
	got, code = h.p5Then("worker", nil, call, there, gone...)
	wantVal(t, "a run for a gone account that no run came before", got, code, strings.NewReplacer("b-registered-old ", "", "b-old-revoked ", "").Replace(all), "")

	// The order of the product: a run, the purge, the run after it. An invitation of the number made since the first run is somebody's
	// new one and stays, even once it is revoked.
	product := append(append([]string{}, arrange...), call, `DELETE FROM ctrlz.tenants WHERE id = '`+b+`'`,
		`INSERT INTO ctrlz.invites (token_hash, phone_e164, expires_at, revoked_at) SELECT sha256(convert_to('p8-b-old-revoked', 'UTF8')), `+old+`, now() + interval '30 days', now()`)
	got, code = h.p5Then("worker", nil, call, there, product...)
	wantVal(t, "the run after the purge knows no number", got, code, "a-never-used a-registered a-registered-old a-renewed b-old-revoked next-person-old-number stranger-revoked", "")
}

// TestMigration0191DeletesTheAnnouncementsOfPurgedAccounts (ADMIN-API-1): the accounts that were purged before the worker deleted the
// announcements written to them. The data step asks ctrlz.tenants whether an account is gone, which has FORCE row level security and no
// policy for the migration role: run as that role it would see no tenant at all and delete the announcements of every live account (the
// class of bug 0139 had). The test takes a database to 0178, plants a live and a purged account, and applies the rest.
func TestMigration0191DeletesTheAnnouncementsOfPurgedAccounts(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	d := c.NewEmptyDB(ctx, t)
	db, err := d.MigratorDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	super, err := d.Super(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer super.Close(context.Background())

	if _, err := migrate.UpTo(ctx, db, 178); err != nil {
		t.Fatal(err)
	}
	live, purged := uuid.New(), uuid.New()
	if _, err := super.Exec(ctx, `INSERT INTO ctrlz.tenants (id, plan_id, status) SELECT $1, p.id, 'active' FROM ctrlz.plans p WHERE p.is_default`, live); err != nil {
		t.Fatal(err)
	}
	if _, err := super.Exec(ctx, `INSERT INTO ctrlz.announcements (audience, tenant_id, body) VALUES ('tenant', $1, 'live'), ('tenant', $2, 'purged'), ('all', NULL, 'all')`,
		live, purged); err != nil {
		t.Fatal(err)
	}
	if _, err := migrate.Up(ctx, db); err != nil {
		t.Fatalf("0191 on a database that holds announcements: %v", err)
	}

	var bodies string
	if err := super.QueryRow(ctx, `SELECT coalesce(string_agg(body, ' ' ORDER BY body), '') FROM ctrlz.announcements WHERE body IN ('live', 'purged', 'all')`).Scan(&bodies); err != nil {
		t.Fatal(err)
	}
	if bodies != "all live" {
		t.Errorf("after 0191 the announcements %q are there, want %q", bodies, "all live")
	}
	// What the step needed is taken back.
	var policies int
	var read, remove bool
	if err := super.QueryRow(ctx, `SELECT (SELECT count(*) FROM pg_policies WHERE schemaname = 'ctrlz' AND tablename = 'announcements' AND 'ctrlz_auth' = ANY (roles)),
		has_any_column_privilege('ctrlz_auth', 'ctrlz.announcements', 'SELECT'), has_table_privilege('ctrlz_auth', 'ctrlz.announcements', 'DELETE')`).Scan(&policies, &read, &remove); err != nil {
		t.Fatal(err)
	}
	if policies != 0 || read || remove {
		t.Errorf("after 0191 ctrlz_auth has %d policies on announcements, SELECT %v, DELETE %v; want none", policies, read, remove)
	}
}
