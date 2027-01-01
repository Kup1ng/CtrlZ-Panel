package catalogtest_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/facts"
	onetenant "github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/tenant"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// These tests run the real replay of p7-admin-ops 9.7 (internal/hostops/restore/facts) on two real databases of the test cluster: `live`
// is the newest database, where the damage or the change happened and the facts are read from, and `old` is the restored one. Both are
// built from the same seed, so a tenant, an Endpoint and a claim have the same id in each and the replay finds them as it would on a
// server. They are container tests: they run on GitHub, not on the machine of the agents (D69).

var scriptSeq atomic.Int64

// psqlIn is the facts.Scripter of the test: the script goes into the container and psql runs it with ON_ERROR_STOP, as the `psql` verb of
// scripts/host-backup.sh does.
type psqlIn struct{ db string }

func (p psqlIn) RunScript(ctx context.Context, script string) (string, error) {
	path := fmt.Sprintf("/tmp/replay-%d.sql", scriptSeq.Add(1))
	if err := cluster.CopyIn(ctx, path, []byte(script), 0o644); err != nil {
		return "", err
	}
	out, code, err := cluster.Exec(ctx, "postgres", []string{"PGOPTIONS=-c client_min_messages=warning"},
		"psql", "-U", "postgres", "-d", p.db, "--no-psqlrc", "-X", "-q", "-At", "-F", "|", "-v", "ON_ERROR_STOP=1", "-f", path)
	if err != nil {
		return "", err
	}
	if code != 0 {
		return "", fmt.Errorf("psql exit %d: %s", code, out)
	}
	return out, nil
}

type replayLab struct {
	live, old *harness
}

func newReplayLab(t *testing.T) *replayLab {
	t.Helper()
	c := testpg.Need(t, cluster)
	// The seed ids are random, so the restored database is seeded with the ids of the newest one: the replay matches tenants, Endpoints and
	// claims by id, and with two unrelated seeds it would find nothing in common.
	live := newHarness(t, c)
	l := &replayLab{live: live, old: newHarnessWith(t, c, live.A, live.B)}
	// The seed leaves each tenant a closed erasure record (done, never purged) so that a table has a row to count. No real account has one
	// and is still there, since the purge deletes the tenant before it stamps the record, and the replay reads such a record as an erasure
	// that is in force. These tests are about the replay's other rules, so the record goes.
	l.execLive("DELETE FROM ctrlz.account_erasures")
	l.execOld("DELETE FROM ctrlz.account_erasures")
	l.alignRowIDs()
	return l
}

// alignRowIDs gives the seeded rows of the restored database the ids that the newest database's rows have, for the tables whose id the seed
// leaves to a default and whose rows the replay meets by that id: a passkey and a recovery code (the use and the sign count come from the
// fact of the same id, and one that the facts lack is deleted), an API token (one whose id the facts lack is revoked) and a reset (written
// DO NOTHING on its id, so another id is a second reset). In a real pair of databases they are the same rows, one older than the other;
// unaligned, the two would be two histories and every case would meet the other's rows as made after the point.
//
// analytics_read_floors is not aligned: a floor is met on its key (tenant, Endpoint, scope), and another id is what it has after the daily
// sweep and a later Clear. A case whose point is another id sets the ids itself (restore_history_test.go).
func (l *replayLab) alignRowIDs() {
	l.old.t.Helper()
	for _, tbl := range []string{"webauthn_credentials", "recovery_codes", "api_tokens", "user_resets"} {
		for _, tenant := range []any{l.live.A.Tenant, l.live.B.Tenant} {
			var id any
			if err := l.live.super.QueryRow(l.live.ctx, "SELECT id FROM ctrlz."+tbl+" WHERE tenant_id = $1", tenant).Scan(&id); err != nil {
				l.live.t.Fatalf("%s: %v", tbl, err)
			}
			l.execOld("UPDATE ctrlz."+tbl+" SET id = $1 WHERE tenant_id = $2", id, tenant)
		}
	}
}

func (l *replayLab) execLive(sql string, args ...any) {
	l.live.t.Helper()
	if _, err := l.live.super.Exec(l.live.ctx, sql, args...); err != nil {
		l.live.t.Fatalf("%s: %v", sql, err)
	}
}

func (l *replayLab) execOld(sql string, args ...any) {
	l.old.t.Helper()
	if _, err := l.old.super.Exec(l.old.ctx, sql, args...); err != nil {
		l.old.t.Fatalf("%s: %v", sql, err)
	}
}

// replay takes the facts from live and replays them into old.
func (l *replayLab) replay(o facts.Options) facts.Report {
	t := l.old.t
	t.Helper()
	f, err := facts.Take(l.live.ctx, psqlIn{db: l.live.db.Name})
	if err != nil {
		t.Fatalf("take: %v", err)
	}
	rep, err := facts.Replay(l.old.ctx, psqlIn{db: l.old.db.Name}, f, o)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	return rep
}

func (l *replayLab) claimState(h *harness, tenantClaim string) string {
	var s string
	if err := h.super.QueryRow(h.ctx, "SELECT state FROM ctrlz.ip_claims WHERE id = $1", tenantClaim).Scan(&s); err != nil {
		h.t.Fatal(err)
	}
	return s
}

// D148: after the replay a claim is active, suspended or released, never pending_proof or grace. A's claim, released after the point in the
// newest database, is released in the restored one with the facts of the live database, with --stale-facts and with --closing-only; B's
// claim, which the facts list as active, is B's alone and no query of B's network is answered under A's policy.
func TestRestoreReplayReleasesAClaimTheFactsDoNotList(t *testing.T) {
	for _, tc := range []struct {
		name         string
		o            facts.Options
		wantB        string
		wantReleased int
	}{
		{"facts of the live database", facts.Options{}, "active", 1},
		{"stale facts", facts.Options{Stale: true}, "released", 2},
		{"closing only", facts.Options{ClosingOnly: true}, "released", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newReplayLab(t)
			l.execLive("UPDATE ctrlz.ip_claims SET state = 'released' WHERE id = $1", l.live.A.Claim)
			if got := l.claimState(l.old, l.old.A.Claim.String()); got != "active" {
				t.Fatalf("the restored database is not the older state: %s", got)
			}
			rep := l.replay(tc.o)
			if got := l.claimState(l.old, l.old.A.Claim.String()); got != "released" {
				t.Errorf("A's claim after the replay: %s", got)
			}
			if got := l.claimState(l.old, l.old.B.Claim.String()); got != tc.wantB {
				t.Errorf("B's claim after the replay: %s, want %s", got, tc.wantB)
			}
			var bad int
			if err := l.old.super.QueryRow(l.old.ctx, "SELECT count(*) FROM ctrlz.ip_claims WHERE state NOT IN ('active','suspended','released')").Scan(&bad); err != nil || bad != 0 {
				t.Errorf("claims in a state of the old machine: %d %v", bad, err)
			}
			// B's tenant, Endpoint and prefix are untouched by A's change.
			var st, prefix string
			if err := l.old.super.QueryRow(l.old.ctx, "SELECT t.status, c.cidr::text FROM ctrlz.tenants t JOIN ctrlz.ip_claims c ON c.tenant_id = t.id WHERE t.id = $1", l.old.B.Tenant).Scan(&st, &prefix); err != nil {
				t.Fatal(err)
			}
			if st != "active" || prefix != l.old.B.Prefix {
				t.Errorf("B: %s %s", st, prefix)
			}
			for _, c := range rep.Counts {
				if c.Rule == "claims_released" && int(c.N) < tc.wantReleased {
					t.Errorf("claims_released %d, want at least %d", c.N, tc.wantReleased)
				}
			}
		})
	}
}

// A replay of the database's own facts into itself changes nothing that a user or a node can see: the claims, the status of the tenants and
// the identity of the Endpoints are the same after it (what it does end is sessions and open work, which is its purpose).
func TestRestoreReplayOfOwnFactsKeepsWhatWasThere(t *testing.T) {
	l := newReplayLab(t)
	digest := func(h *harness) string {
		var d string
		err := h.super.QueryRow(h.ctx, `SELECT
 coalesce((SELECT string_agg(id::text || state, ',' ORDER BY id) FROM ctrlz.ip_claims), '') || '|' ||
 coalesce((SELECT string_agg(id::text || status, ',' ORDER BY id) FROM ctrlz.tenants), '') || '|' ||
 coalesce((SELECT string_agg(id::text || resolver_id || admin_state, ',' ORDER BY id) FROM ctrlz.endpoints), '')`).Scan(&d)
		if err != nil {
			h.t.Fatal(err)
		}
		return d
	}
	before := digest(l.live)
	f, err := facts.Take(l.live.ctx, psqlIn{db: l.live.db.Name})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := facts.Replay(l.live.ctx, psqlIn{db: l.live.db.Name}, f, facts.Options{}); err != nil {
		t.Fatal(err)
	}
	if after := digest(l.live); after != before {
		t.Fatalf("the replay of a database's own facts changed it:\n%s\n%s", before, after)
	}
}

// Endpoints: the facts' identity and state come back in a normal replay (a rotated resolver stays rotated), --closing-only keeps what
// narrowed and gives a random identity to the one it cannot trust, and an Endpoint that the facts do not have is hard_disabled with a random
// identity and is named for the rotation of step 10. B's Endpoint is not touched by any of it.
func TestRestoreReplayEndpoints(t *testing.T) {
	const rotated = "abcdefghijklmnopqrstuvwxyz"
	const extra = "bcdefghijklmnopqrstuvwxyz2"
	endpointOf := func(h *harness, id any) (resolver, state string) {
		if err := h.super.QueryRow(h.ctx, "SELECT resolver_id, admin_state FROM ctrlz.endpoints WHERE id = $1", id).Scan(&resolver, &state); err != nil {
			h.t.Fatal(err)
		}
		return
	}
	for _, closing := range []bool{false, true} {
		name := "normal"
		if closing {
			name = "closing only"
		}
		t.Run(name, func(t *testing.T) {
			l := newReplayLab(t)
			bBefore, bState := endpointOf(l.old, l.old.B.Endpoint)
			// In the newest database A's Endpoint was rotated and switched off.
			l.execLive("UPDATE ctrlz.endpoints SET resolver_id = $1, admin_state = 'hard_disabled' WHERE id = $2", rotated, l.live.A.Endpoint)
			// In the restored database a later Endpoint of B exists that the newest database never had.
			l.execOld(`INSERT INTO ctrlz.endpoints (tenant_id, id, name, type, group_id, resolver_id, profile_id, profile2_id)
 SELECT tenant_id, gen_random_uuid(), 'later', 'doh_client', group_id, $1, profile_id, profile2_id FROM ctrlz.endpoints WHERE id = $2`, extra, l.old.B.Endpoint)
			rep := l.replay(facts.Options{ClosingOnly: closing})

			gotA, stateA := endpointOf(l.old, l.old.A.Endpoint)
			if stateA != "hard_disabled" {
				t.Errorf("A's Endpoint state %s: a switch-off after the point holds in both modes", stateA)
			}
			if closing {
				if gotA == rotated || gotA == l.old.A.ResolveID {
					t.Errorf("closing-only kept an identity it cannot trust: %s", gotA)
				}
			} else if gotA != rotated {
				t.Errorf("a normal replay did not bring back the newest identity: %s", gotA)
			}
			gotB, stateB := endpointOf(l.old, l.old.B.Endpoint)
			if gotB != bBefore || stateB != bState {
				t.Errorf("B's Endpoint changed: %s %s", gotB, stateB)
			}
			var laterState string
			var laterID string
			if err := l.old.super.QueryRow(l.old.ctx, "SELECT admin_state, resolver_id FROM ctrlz.endpoints WHERE name = 'later'").Scan(&laterState, &laterID); err != nil {
				t.Fatal(err)
			}
			if laterState != "hard_disabled" || laterID == extra {
				t.Errorf("an Endpoint the facts do not have: %s %s", laterState, laterID)
			}
			var named bool
			for _, e := range rep.Rotate {
				if strings.EqualFold(e.Tenant, l.old.B.Tenant.String()) {
					named = true
				}
				if strings.EqualFold(e.Tenant, l.old.A.Tenant.String()) && !closing {
					t.Errorf("A's Endpoint is named for a rotation in a normal replay")
				}
			}
			if !named {
				t.Errorf("B's later Endpoint is not named for the rotation of step 10: %+v", rep.Rotate)
			}
		})
	}
}

// Tenants: a suspension or a hold after the point holds in both modes; a tenant that the facts show active and the restored database
// suspended is opened by a normal replay and kept suspended by --closing-only (what opened something does not come back).
func TestRestoreReplayTenantStatus(t *testing.T) {
	status := func(h *harness, id any) string {
		var s string
		if err := h.super.QueryRow(h.ctx, "SELECT status FROM ctrlz.tenants WHERE id = $1", id).Scan(&s); err != nil {
			h.t.Fatal(err)
		}
		return s
	}
	for _, closing := range []bool{false, true} {
		t.Run(fmt.Sprintf("closing only %v", closing), func(t *testing.T) {
			l := newReplayLab(t)
			l.execLive("UPDATE ctrlz.tenants SET status = 'suspended' WHERE id = $1", l.live.A.Tenant)
			l.execOld("UPDATE ctrlz.tenants SET status = 'suspended' WHERE id = $1", l.old.B.Tenant)
			l.replay(facts.Options{ClosingOnly: closing})
			if got := status(l.old, l.old.A.Tenant); got != "suspended" {
				t.Errorf("A suspended after the point: %s", got)
			}
			wantB := "active"
			if closing {
				wantB = "suspended"
			}
			if got := status(l.old, l.old.B.Tenant); got != wantB {
				t.Errorf("B: %s, want %s", got, wantB)
			}
		})
	}
}

// A deletion ended the holds of the account, and the point of the restore is from before it (ACCJ-S3-1). The restored account is deleting with
// the holds that the newest database has, which is none, so that it can be purged when its grace ends, and an undo still brings the sanction
// back. With --closing-only the sanction of the point comes back with the undo even when it was lifted before the deletion. B, sanctioned in
// both databases, stays as it is. Catches: the point's hold left on the account or on an Endpoint (one the facts do not have too), which
// refuses every purge with account_held; a sanction lost; and a statement that reaches the other tenant.
func TestRestoreReplayEndsTheHoldsOfADeletedAccount(t *testing.T) {
	const extra = "cdefghijklmnopqrstuvwxyz23"
	for _, c := range []struct {
		name     string
		closing  bool
		recorded bool // the deletion itself ended the sanction, so its erasure row says so
		undone   string
	}{
		{"normal", false, true, "suspended/true/true"},
		{"closing only", true, true, "suspended/true/true"},
		{"normal, lifted before the deletion", false, false, "active/false/false"},
		{"closing only, lifted before the deletion", true, false, "suspended/true/true"},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newReplayLab(t)
			a, b := l.old.A.Tenant.String(), l.old.B.Tenant.String()
			sanction := func(exec func(string, ...any), tenant, endpoint any) {
				exec("UPDATE ctrlz.tenants SET status = 'suspended', admin_hold = true WHERE id = $1", tenant)
				exec("UPDATE ctrlz.endpoints SET admin_hold = true WHERE id = $1", endpoint)
			}
			sanction(l.execOld, l.old.A.Tenant, l.old.A.Endpoint)
			sanction(l.execOld, l.old.B.Tenant, l.old.B.Endpoint)
			sanction(l.execLive, l.live.B.Tenant, l.live.B.Endpoint)
			// An Endpoint of A with a hold that the newest database no longer has at all.
			l.execOld(`INSERT INTO ctrlz.endpoints (tenant_id, id, name, type, group_id, resolver_id, profile_id, profile2_id, admin_hold)
 SELECT tenant_id, gen_random_uuid(), 'gone', 'doh_client', group_id, $1, profile_id, profile2_id, true FROM ctrlz.endpoints WHERE id = $2`, extra, l.old.A.Endpoint)
			held := []uuid.UUID{}
			if c.recorded {
				held = append(held, l.live.A.Endpoint)
			}
			l.execLive("UPDATE ctrlz.tenants SET status = 'deleting' WHERE id = $1", l.live.A.Tenant)
			l.execLive(`INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics, was_suspended, was_held, held_endpoint_ids)
 VALUES ($1, 'admin', false, $2, $2, $3)`, l.live.A.Tenant, c.recorded, held)

			l.replay(facts.Options{ClosingOnly: c.closing})

			state := func(tenant string) string {
				return l.old.str(fmt.Sprintf(`SELECT status || '/' || admin_hold::text || '/' ||
 (SELECT bool_or(e.admin_hold)::text FROM ctrlz.endpoints e WHERE e.tenant_id = t.id) FROM ctrlz.tenants t WHERE t.id = '%s'`, tenant))
			}
			if got := state(a); got != "deleting/false/false" {
				t.Errorf("A after the replay: %s, want it deleting with no hold", got)
			}
			if got := state(b); got != "suspended/true/true" {
				t.Errorf("B after the replay: %s, want it as it was", got)
			}
			after := fmt.Sprintf(`SELECT status || '/' || admin_hold::text || '/' ||
 (SELECT admin_hold::text FROM ctrlz.endpoints WHERE id = '%s') FROM ctrlz.tenants WHERE id = '%s'`, l.old.A.Endpoint, a)
			got, code := l.old.p5Then("admin", &a, `SELECT ctrlz_fn.admin_undo_delete()`, after, `DELETE FROM ctrlz.restore_phones WHERE tenant_id = '`+a+`'`)
			wantVal(t, "A brought back", got, code, c.undone, "")
			got, code = l.old.p5Run("worker", nil, []string{`UPDATE ctrlz.tenants SET deleted_at = now() - interval '8 days', purge_seq = 1 WHERE id = '` + a + `'`},
				`SELECT ctrlz_fn.worker_purge_tenant('`+a+`')`)
			wantVal(t, "the purge of A after its grace", got, code, "true", "")
		})
	}
}

// The worker opens the purge of a deleted account's statistics only when tenants.delete_analytics is set (P5 7.4), so an account that stays
// deleting after the replay has the choice of its deletion and not the point's. A chose to keep its statistics, and the point has the column's
// default, which would purge them; B chose to erase them, and the point has the choice of an earlier time, which would keep them for good.
// Both modes, since the choice is part of the deletion that holds in both. Catches: the point's value left on either account.
//
// The retention and cleanup periods travel with it, since an undo brings the account back with them. A shortened its periods after the
// point, so both modes take the newest ones; B lengthened them, so a normal replay takes the newest and --closing-only the point's.
// Catches: a column left at the point's value, the two modes swapped, and one account given the other's values.
func TestRestoreReplayKeepsTheStatisticsChoiceOfADeletedAccount(t *testing.T) {
	for _, closing := range []bool{false, true} {
		t.Run(fmt.Sprintf("closing only %v", closing), func(t *testing.T) {
			l := newReplayLab(t)
			l.execOld("UPDATE ctrlz.tenants SET delete_analytics = false WHERE id = $1", l.old.B.Tenant)
			const long = "UPDATE ctrlz.tenants SET raw_retention_days = 30, aggregate_retention_months = 12, client_cleanup_days = NULL, ip_cleanup_days = 365 WHERE id = $1"
			const short = "UPDATE ctrlz.tenants SET raw_retention_days = 1, aggregate_retention_months = 1, client_cleanup_days = 30, ip_cleanup_days = 30 WHERE id = $1"
			l.execOld(long, l.old.A.Tenant)
			l.execLive(short, l.live.A.Tenant)
			l.execOld(short, l.old.B.Tenant)
			l.execLive(long, l.live.B.Tenant)
			for _, d := range []struct {
				tenant uuid.UUID
				erase  bool
			}{{l.live.A.Tenant, false}, {l.live.B.Tenant, true}} {
				l.execLive("UPDATE ctrlz.tenants SET status = 'deleting', deleted_at = now(), delete_analytics = $2 WHERE id = $1", d.tenant, d.erase)
				l.execLive("INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics) VALUES ($1, 'user', $2)", d.tenant, !d.erase)
			}

			l.replay(facts.Options{ClosingOnly: closing})

			keptByB := "30/12/off/365"
			if closing {
				keptByB = "1/1/30/30"
			}
			for _, c := range []struct {
				who    string
				tenant uuid.UUID
				want   string
			}{{"A", l.old.A.Tenant, "deleting/false/1/1/30/30"}, {"B", l.old.B.Tenant, "deleting/true/" + keptByB}} {
				if got := l.old.str(fmt.Sprintf(`SELECT concat_ws('/', status, delete_analytics::text, raw_retention_days, aggregate_retention_months,
 coalesce(client_cleanup_days::text, 'off'), coalesce(ip_cleanup_days::text, 'off')) FROM ctrlz.tenants WHERE id = '%s'`, c.tenant)); got != c.want {
					t.Errorf("%s after the replay: %s, want %s", c.who, got, c.want)
				}
			}
		})
	}
}

// An account whose erasure finished after the point is deleted by the replay, and with it the rows that name it or its people and hang on no
// foreign key, which the DELETE of the tenant does not reach (p7-admin-ops 5.5). A's announcement, login codes, SMS and invitations go: the one
// it registered through, the one to its number, and to the number it gave up those that are revoked, made before the account or revoked in the
// newest database. The open invitation to that number made after the account stays, since it may be somebody else's by now. B, which lives on,
// keeps every row. Catches: a row of the erased account left, and a statement that reaches the other tenant or a later invitation.
// The newest database holds the invitations that a purge leaves: all of B's, and of A's the later ones (section 5 removes the others).
func TestRestoreReplayRemovesTheTracesOfAnErasedAccount(t *testing.T) {
	for _, closing := range []bool{false, true} {
		t.Run(fmt.Sprintf("closing only %v", closing), func(t *testing.T) {
			l := newReplayLab(t)
			type account struct {
				tenant               uuid.UUID
				phone, given, notice string
				later                uuid.UUID // the invitation that is open here and revoked in the newest database
			}
			a := account{l.old.A.Tenant, l.old.A.Phone, "+989141110001", "+989142220001", uuid.New()}
			b := account{l.old.B.Tenant, l.old.B.Phone, "+989141110002", "+989142220002", uuid.New()}
			for _, c := range []account{a, b} {
				const insert = `INSERT INTO ctrlz.invites (id, token_hash, phone_e164, expires_at, accepted_tenant_id, used_at, revoked_at, created_at)
 VALUES ($1, sha256(uuid_send($1)), $2, now() + interval '1 day', `
				invite := func(id uuid.UUID, phone, values string) { l.execOld(insert+values+`)`, id, phone) }
				made := "(SELECT created_at FROM ctrlz.tenants WHERE id = '" + c.tenant.String() + "')"
				// B lives on, so the newest database has every one of its invitations; A's purge leaves only the later one.
				both := func(id uuid.UUID, phone, values string) {
					invite(id, phone, values)
					if c.tenant == b.tenant {
						l.execLive(insert+values+`)`, id, phone)
					}
				}
				both(uuid.New(), c.given, "'"+c.tenant.String()+"', now(), NULL, "+made)
				both(uuid.New(), c.phone, "NULL, NULL, NULL, now()")
				both(uuid.New(), c.given, "NULL, NULL, now(), now()")
				both(uuid.New(), c.given, "NULL, NULL, NULL, "+made+" - interval '1 hour'")
				stays := uuid.New()
				invite(stays, c.given, "NULL, NULL, NULL, now()")
				l.execLive(insert+"NULL, NULL, NULL, now())", stays, c.given)
				invite(c.later, c.given, "NULL, NULL, NULL, now()")
				l.execLive(`INSERT INTO ctrlz.invites (id, token_hash, phone_e164, expires_at, revoked_at)
 VALUES ($1, sha256(uuid_send($1)), $2, now() + interval '1 day', now())`, c.later, c.given)

				l.execOld("INSERT INTO ctrlz.announcements (audience, tenant_id, body) VALUES ('tenant', $1, 'to this account')", c.tenant)
				l.execOld("INSERT INTO ctrlz.otp_challenges (phone_e164, purpose, code_hash, expires_at) VALUES ($1, 'login', '\\x01', now() + interval '5 minutes')", c.phone)
				l.execOld("INSERT INTO ctrlz.otp_challenges (tenant_id, phone_e164, purpose, code_hash, expires_at) VALUES ($1, $2, 'login', '\\x01', now() + interval '5 minutes')", c.tenant, c.given)
				l.execOld("INSERT INTO ctrlz.sms_outbox (kind, phone_e164, template_key, locale) VALUES ('test', $1, 'otp', 'fa')", c.phone)
				// A notice has the id of its notification, which is how it is found when the number is not one the account holds.
				l.execOld(`INSERT INTO ctrlz.sms_outbox (id, kind, phone_e164, template_key, locale)
 SELECT id, 'notice', $2, 'notice_passkey', 'fa' FROM ctrlz.notifications WHERE tenant_id = $1`, c.tenant, c.notice)
			}
			traces := func(c account) string {
				return l.old.str(fmt.Sprintf(`SELECT concat_ws('/',
 (SELECT count(*) FROM ctrlz.announcements WHERE tenant_id = '%[1]s'),
 (SELECT count(*) FROM ctrlz.invites WHERE accepted_tenant_id = '%[1]s' OR phone_e164 IN ('%[2]s', '%[3]s')),
 (SELECT count(*) FROM ctrlz.otp_challenges WHERE tenant_id = '%[1]s' OR phone_e164 IN ('%[2]s', '%[3]s')),
 (SELECT count(*) FROM ctrlz.sms_outbox WHERE phone_e164 IN ('%[2]s', '%[4]s')))`, c.tenant, c.phone, c.given, c.notice))
			}
			for _, c := range []account{a, b} {
				if got := traces(c); got != "1/6/2/2" {
					t.Fatalf("the rows of %s before the replay: %s", c.tenant, got)
				}
			}
			l.execLive("INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics, purged_at) VALUES ($1, 'user', false, now())", l.live.A.Tenant)
			l.execLive("DELETE FROM ctrlz.tenants WHERE id = $1", l.live.A.Tenant)

			l.replay(facts.Options{ClosingOnly: closing})

			if got := traces(a); got != "0/1/0/0" {
				t.Errorf("A's announcements/invitations/codes/SMS after the replay: %s, want only the later invitation", got)
			}
			if got := l.old.str("SELECT count(*)::text FROM ctrlz.tenants WHERE id = '" + a.tenant.String() + "'"); got != "0" {
				t.Errorf("A is still there")
			}
			if got := traces(b); got != "1/6/2/2" {
				t.Errorf("B's rows after the replay: %s, want them all", got)
			}
		})
	}
}

// --closing-only suspends an account whose credentials differ. An account that is being deleted is not active, so what keeps it from coming
// back usable is its erasure row (J45-sec2-1). A and B are both being deleted in the newest database and only A's user differs, by a moved
// number or a new password. Both ways back, the panel's and the host's, then give A `suspended`, and B comes back as it was. Catches:
// was_suspended not written, written for every ending account or in a normal replay, and a way back that gives `active` all the same.
func TestRestoreReplayADeletedAccountThatDiffersComesBackSuspended(t *testing.T) {
	const moved = "phone_e164 = '+989141110009'"
	for _, c := range []struct {
		name    string
		change  string
		closing bool
		kept    int // numbers of A left to settle
		want    string
	}{
		{"closing only, number moved", moved, true, 1, "suspended"},
		{"closing only, new password", "password_hash = 'argon2id$later'", true, 0, "suspended"},
		{"normal, number moved", moved, false, 0, "active"},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newReplayLab(t)
			// Every seeded tenant has a number to settle. These start with none, so a row found below is the replay's.
			l.execLive("DELETE FROM ctrlz.restore_phones")
			l.execOld("DELETE FROM ctrlz.restore_phones")
			a, b := l.old.A.Tenant.String(), l.old.B.Tenant.String()
			l.execLive("UPDATE ctrlz.users SET "+c.change+" WHERE id = $1", l.live.A.User)
			for _, id := range []uuid.UUID{l.live.A.Tenant, l.live.B.Tenant} {
				l.execLive("UPDATE ctrlz.tenants SET status = 'deleting', deleted_at = now() WHERE id = $1", id)
				l.execLive("INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics) VALUES ($1, 'user', true)", id)
			}

			l.replay(facts.Options{ClosingOnly: c.closing})

			written := func(id string) string {
				return l.old.str(fmt.Sprintf(`SELECT was_suspended::text || '/' || (SELECT count(*) FROM ctrlz.restore_phones WHERE tenant_id = '%[1]s')
 FROM ctrlz.account_erasures WHERE tenant_id = '%[1]s' AND done_at IS NULL`, id))
			}
			if got, want := written(a), fmt.Sprintf("%v/%d", c.want == "suspended", c.kept); got != want {
				t.Errorf("A's erasure row and kept numbers: %s, want %s", got, want)
			}
			if got := written(b); got != "false/0" {
				t.Errorf("B's erasure row and kept numbers: %s, want false/0", got)
			}
			status := func(id string) string { return "SELECT status FROM ctrlz.tenants WHERE id = '" + id + "'" }

			// The panel's way back (rolled back, so the host's way starts from the same state).
			got, code := l.old.p5Then("admin", &a, `SELECT ctrlz_fn.admin_undo_delete()`, status(a))
			wantVal(t, "A brought back in the panel", got, code, c.want, "")
			got, code = l.old.p5Then("admin", &b, `SELECT ctrlz_fn.admin_undo_delete()`, status(b))
			wantVal(t, "B brought back in the panel", got, code, "active", "")

			host := func(id uuid.UUID) onetenant.Report {
				script, err := onetenant.CopyScript(onetenant.Spec{Tenant: id, Mode: onetenant.ModeUndoWindow, UndoErasure: true})
				if err != nil {
					t.Fatal(err)
				}
				out, err := psqlIn{db: l.old.db.Name}.RunScript(l.old.ctx, script)
				if err != nil {
					t.Fatalf("the host's undo: %v", err)
				}
				rep, err := onetenant.ParseReport(out)
				if err != nil {
					t.Fatal(err)
				}
				return rep
			}
			if rep := host(l.old.A.Tenant); rep.Unsettled != (c.kept > 0) {
				t.Errorf("the host's report of A says unsettled %v with %d numbers kept", rep.Unsettled, c.kept)
			}
			if got := l.old.str(status(a)); got != c.want {
				t.Errorf("A brought back on the host: %s, want %s", got, c.want)
			}
			if got := l.old.str(status(b)); got != "deleting" {
				t.Errorf("the undo of A moved B to %s", got)
			}
			if rep := host(l.old.B.Tenant); rep.Unsettled {
				t.Error("the host's report of B says unsettled")
			}
			if got := l.old.str(status(b)); got != "active" {
				t.Errorf("B brought back on the host: %s", got)
			}
		})
	}
}

// The trigger that ends a waiting change of number with a deletion does not run for the superuser of the replay, and a restore to the end of
// the log sets no restored_to (J45-sec2-2). A is being deleted in the newest database and has an open change in the restored one; B, which
// lives on, has one too. A's ends and B's still waits, in both modes.
func TestRestoreReplayEndsTheWaitingNumberChangeOfADeletedAccount(t *testing.T) {
	for _, closing := range []bool{false, true} {
		t.Run(fmt.Sprintf("closing only %v", closing), func(t *testing.T) {
			l := newReplayLab(t)
			wait := func(tenant, user uuid.UUID, phone string) {
				l.execOld(`INSERT INTO ctrlz.admin_phone_changes (tenant_id, id, user_id, new_phone_e164, requested_at, apply_after)
 VALUES ($1, gen_random_uuid(), $2, $3, now(), now() + interval '72 hours')`, tenant, user, phone)
			}
			wait(l.old.A.Tenant, l.old.A.User, "+989141110011")
			wait(l.old.B.Tenant, l.old.B.User, "+989141110012")
			l.execLive("UPDATE ctrlz.tenants SET status = 'deleting', deleted_at = now() WHERE id = $1", l.live.A.Tenant)
			l.execLive("INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics) VALUES ($1, 'user', true)", l.live.A.Tenant)

			l.replay(facts.Options{ClosingOnly: closing})

			// The seed's own change is two months old and applied.
			of := func(tenant uuid.UUID) string {
				return l.old.str("SELECT coalesce(max(outcome), 'waiting') FROM ctrlz.admin_phone_changes WHERE requested_at > now() - interval '1 day' AND tenant_id = '" + tenant.String() + "'")
			}
			if got := of(l.old.A.Tenant); got != "cancelled_system" {
				t.Errorf("A's change after the replay: %s", got)
			}
			if got := of(l.old.B.Tenant); got != "waiting" {
				t.Errorf("B's change after the replay: %s", got)
			}
		})
	}
}

// A change of number that the newest database applied after the point comes back open, while the account takes the new number from the
// facts (J46-data1-2). A normal replay ends it as applied, dated at its apply_after, so the worker does not later tell A that the change
// was cancelled, and writes A the notice and the audit row the newest database had (J46-trust2-2). B, whose number in the facts is not the asked one, still waits, and --closing-only, which keeps
// A's old number, leaves A's row to the worker.
//
// Mutations: no statement (A waits); the number not compared (B's row ends); the closing-only test dropped; no notice or no audit row for
// A; either written for B, whose change was not applied.
func TestRestoreReplayEndsANumberChangeThatWasApplied(t *testing.T) {
	for _, closing := range []bool{false, true} {
		t.Run(fmt.Sprintf("closing only %v", closing), func(t *testing.T) {
			l := newReplayLab(t)
			const phoneA, phoneB = "+989141110021", "+989141110022"
			wait := func(tenant, user uuid.UUID, phone string) {
				l.execOld(`INSERT INTO ctrlz.admin_phone_changes (tenant_id, id, user_id, new_phone_e164, requested_at, apply_after)
 VALUES ($1, gen_random_uuid(), $2, $3, now() - interval '4 days', now() - interval '1 day')`, tenant, user, phone)
			}
			wait(l.old.A.Tenant, l.old.A.User, phoneA)
			wait(l.old.B.Tenant, l.old.B.User, phoneB)
			// The worker applied A's change in the newest database. B's was not applied there.
			l.execLive("UPDATE ctrlz.users SET phone_e164 = $1, phone_verified_at = NULL WHERE id = $2", phoneA, l.live.A.User)

			l.replay(facts.Options{ClosingOnly: closing})

			of := func(tenant uuid.UUID, column string) string {
				return l.old.str("SELECT coalesce(max(" + column + "), 'waiting') FROM ctrlz.admin_phone_changes WHERE requested_at > now() - interval '7 days' AND tenant_id = '" + tenant.String() + "'")
			}
			want := "applied"
			if closing {
				want = "waiting"
			}
			if got := of(l.old.A.Tenant, "outcome"); got != want {
				t.Errorf("A's change after the replay: %s, want %s", got, want)
			}
			if got := of(l.old.B.Tenant, "outcome"); got != "waiting" {
				t.Errorf("B's change after the replay: %s, want waiting", got)
			}
			told := func(tenant uuid.UUID) string {
				return l.old.str(fmt.Sprintf(`SELECT (SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = '%[1]s' AND kind = 'admin_phone_changed' AND severity = 'critical')::text
 || '/' || (SELECT count(*) FROM ctrlz.tenant_audit_log WHERE tenant_id = '%[1]s' AND action = 'phone.admin_change')::text`, tenant))
			}
			wantTold := "1/1"
			if closing {
				wantTold = "0/0"
			}
			if got := told(l.old.A.Tenant); got != wantTold {
				t.Errorf("A's notices and audit rows of the change: %s, want %s", got, wantTold)
			}
			if got := told(l.old.B.Tenant); got != "0/0" {
				t.Errorf("B's notices and audit rows of a change that was not applied: %s", got)
			}
			if !closing {
				if got := of(l.old.A.Tenant, "(ended_at = apply_after)::text"); got != "true" {
					t.Errorf("A's change is not dated at its apply_after: %s", got)
				}
			}
		})
	}
}

// The claim link of an Endpoint is a credential of its own (D82, X8): a link renewed after the point does not come back as the older one (a
// normal replay takes the newest database's, --closing-only voids it), and a link that exists only in the restored database is voided in both
// modes, since the newest database no longer has it. A's and B's links are the two cases; nothing else of either Endpoint is looked at.
func TestRestoreReplayClaimLinks(t *testing.T) {
	linkOf := func(h *harness, id any) (hash []byte) {
		if err := h.super.QueryRow(h.ctx, "SELECT claim_link_hash FROM ctrlz.endpoints WHERE id = $1", id).Scan(&hash); err != nil {
			h.t.Fatal(err)
		}
		return hash
	}
	const set = `UPDATE ctrlz.endpoints SET claim_link_hash = decode(repeat($1, 32), 'hex'), claim_link_ct = '\x01', claim_link_key = 1, claim_link_at = now() WHERE id = $2`
	for _, closing := range []bool{false, true} {
		t.Run(fmt.Sprintf("closing only %v", closing), func(t *testing.T) {
			l := newReplayLab(t)
			l.execOld(set, "aa", l.old.A.Endpoint)   // the link of the restored moment
			l.execLive(set, "bb", l.live.A.Endpoint) // renewed since
			l.execOld(set, "cc", l.old.B.Endpoint)   // a link the newest database has none of
			l.replay(facts.Options{ClosingOnly: closing})
			gotA, gotB := linkOf(l.old, l.old.A.Endpoint), linkOf(l.old, l.old.B.Endpoint)
			if closing {
				if gotA != nil {
					t.Errorf("--closing-only left a differing claim link of A: %x", gotA[:2])
				}
			} else if len(gotA) != 32 || gotA[0] != 0xbb {
				t.Errorf("a normal replay did not bring back the newest claim link of A: %x", gotA)
			}
			if gotB != nil {
				t.Errorf("a claim link that the newest database does not have came back: %x", gotB[:2])
			}
		})
	}
}

// C1-r1-7: an Endpoint that the newest database does not have (its tenant deleted it, perhaps to end a leaked claim link) comes back
// hard_disabled with a random identity, and its claim link does not come back with it, in both modes and with --undelete.
func TestRestoreReplayVoidsTheLinkOfAnEndpointTheFactsDoNotHave(t *testing.T) {
	for _, tc := range []struct {
		name string
		o    facts.Options
	}{{"normal", facts.Options{}}, {"closing only", facts.Options{ClosingOnly: true}}, {"undelete", facts.Options{Undelete: true}}} {
		t.Run(tc.name, func(t *testing.T) {
			l := newReplayLab(t)
			l.execOld(`INSERT INTO ctrlz.endpoints (tenant_id, id, name, type, group_id, resolver_id, profile_id, profile2_id, claim_link_hash, claim_link_ct, claim_link_key, claim_link_at)
 SELECT tenant_id, gen_random_uuid(), 'deleted later', 'doh_client', group_id, 'cdefghijklmnopqrstuvwxyz23', profile_id, profile2_id, decode(repeat('dd', 32), 'hex'), '\x01', 1, now()
   FROM ctrlz.endpoints WHERE id = $1`, l.old.A.Endpoint)
			l.replay(tc.o)
			var n int
			if err := l.old.super.QueryRow(l.old.ctx, "SELECT count(*) FROM ctrlz.endpoints WHERE name = 'deleted later' AND claim_link_hash IS NOT NULL").Scan(&n); err != nil || n != 0 {
				t.Fatalf("the link of an Endpoint the facts do not have survived the replay: %d %v", n, err)
			}
		})
	}
}

// C1-r1-5: a node that was removed after the point is not in the facts. With --closing-only and the answer `restored` it does not come back
// active (and with NULL serials, which would let any certificate with its key in): it is revoked and its key is retired.
func TestRestoreReplayClosingOnlyKeepsARemovedNodeOut(t *testing.T) {
	for _, answer := range []string{"", "restored"} {
		t.Run("answer "+answer, func(t *testing.T) {
			l := newReplayLab(t)
			l.execOld(`INSERT INTO ctrlz.nodes (slot, name, dns_advertised_ip, spki_sha256, cert_serial) VALUES (4, 'removed later', '192.0.2.4', decode(repeat('ee', 32), 'hex'), 'serial')`)
			l.execOld(`UPDATE ctrlz.nodes SET status = 'active' WHERE name = 'removed later'`)
			l.replay(facts.Options{ClosingOnly: true, MachinesAnswer: answer, DomainAnswer: answer})
			var status string
			var serial *string
			if err := l.old.super.QueryRow(l.old.ctx, "SELECT status, cert_serial FROM ctrlz.nodes WHERE name = 'removed later'").Scan(&status, &serial); err != nil {
				t.Fatal(err)
			}
			if status != "revoked" {
				t.Errorf("a node removed after the point came back %s", status)
			}
			var retired int
			if err := l.old.super.QueryRow(l.old.ctx, "SELECT count(*) FROM ctrlz.node_spki_retired WHERE spki_sha256 = decode(repeat('ee', 32), 'hex')").Scan(&retired); err != nil || retired != 1 {
				t.Errorf("its key is not retired: %d %v", retired, err)
			}
		})
	}
}

// tokenIPs reads the list and the revocation of the tenant's one API token.
func tokenIPs(h *harness, tenant any) (ips string, revoked bool) {
	h.t.Helper()
	if err := h.super.QueryRow(h.ctx, "SELECT allowed_ips::text, revoked_at IS NOT NULL FROM ctrlz.api_tokens WHERE tenant_id = $1", tenant).Scan(&ips, &revoked); err != nil {
		h.t.Fatal(err)
	}
	return ips, revoked
}

// C1-r3-1: the allowed_ips of an API token. Normal: the facts' list replaces the restored one, an empty list (any address) too. Closing-only:
// an empty restored list takes the facts' list, a non-empty one is cut to the entries both lists have, an empty cut revokes the token, and a
// facts list that is empty (any address) keeps the restored list. B's token is the same in both databases and is never touched.
func TestRestoreReplayAPITokenAllowedIPs(t *testing.T) {
	const seedB = "{198.51.100.0/24}"
	for _, tc := range []struct {
		name        string
		closing     bool
		live, old   string
		wantIPs     string
		wantRevoked bool
	}{
		{"normal: the facts' list", false, "{10.0.0.0/8}", "{198.51.100.0/24}", "{10.0.0.0/8}", false},
		{"normal: the facts say any address", false, "{}", "{198.51.100.0/24}", "{}", false},
		{"closing only: restored any address takes the facts' list", true, "{10.0.0.0/8}", "{}", "{10.0.0.0/8}", false},
		{"closing only: the common entries", true, "{10.0.0.0/8}", "{10.0.0.0/8,192.0.2.0/24}", "{10.0.0.0/8}", false},
		{"closing only: nothing in common revokes", true, "{10.0.0.0/8}", "{192.0.2.0/24}", "{}", true},
		{"closing only: the facts say any address", true, "{}", "{192.0.2.0/24}", "{192.0.2.0/24}", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newReplayLab(t)
			l.execLive("UPDATE ctrlz.api_tokens SET allowed_ips = $1::text::cidr[] WHERE tenant_id = $2", tc.live, l.live.A.Tenant)
			l.execOld("UPDATE ctrlz.api_tokens SET allowed_ips = $1::text::cidr[] WHERE tenant_id = $2", tc.old, l.old.A.Tenant)
			l.replay(facts.Options{ClosingOnly: tc.closing})
			gotIPs, gotRevoked := tokenIPs(l.old, l.old.A.Tenant)
			if gotIPs != tc.wantIPs || gotRevoked != tc.wantRevoked {
				t.Errorf("A's token: %s revoked %v, want %s revoked %v", gotIPs, gotRevoked, tc.wantIPs, tc.wantRevoked)
			}
			if bIPs, bRevoked := tokenIPs(l.old, l.old.B.Tenant); bIPs != seedB || bRevoked {
				t.Errorf("B's token changed: %s revoked %v", bIPs, bRevoked)
			}
		})
	}
}

// C1-r3-2: a facts row of a token that lacks its list keeps the restored list (an empty one would lift the token's address limit), and a list
// that is not a JSON array stops the replay with nothing kept.
func TestRestoreReplayAPITokenListNeverWidens(t *testing.T) {
	cut := func(t *testing.T, l *replayLab, edit func(m map[string]any)) *facts.Facts {
		t.Helper()
		f, err := facts.Take(l.live.ctx, psqlIn{db: l.live.db.Name})
		if err != nil {
			t.Fatal(err)
		}
		for i, raw := range f.Rows["api_tokens"] {
			var m map[string]any
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Fatal(err)
			}
			edit(m)
			b, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			f.Rows["api_tokens"][i] = b
		}
		return f
	}
	for _, closing := range []bool{false, true} {
		t.Run(fmt.Sprintf("absent key, closing only %v", closing), func(t *testing.T) {
			l := newReplayLab(t)
			f := cut(t, l, func(m map[string]any) { delete(m, "allowed_ips") })
			if _, err := facts.Replay(l.old.ctx, psqlIn{db: l.old.db.Name}, f, facts.Options{ClosingOnly: closing}); err != nil {
				t.Fatalf("replay: %v", err)
			}
			if ips, revoked := tokenIPs(l.old, l.old.A.Tenant); ips != "{198.51.100.0/24}" || revoked {
				t.Errorf("a token whose facts row has no list: %s revoked %v", ips, revoked)
			}
		})
		t.Run(fmt.Sprintf("not an array, closing only %v", closing), func(t *testing.T) {
			l := newReplayLab(t)
			f := cut(t, l, func(m map[string]any) { m["allowed_ips"] = "{198.51.100.0/24}" })
			if _, err := facts.Replay(l.old.ctx, psqlIn{db: l.old.db.Name}, f, facts.Options{ClosingOnly: closing}); err == nil {
				t.Fatal("a list that is not a JSON array was replayed")
			}
			// The failed script rolled back: the token is as restored.
			if ips, revoked := tokenIPs(l.old, l.old.A.Tenant); ips != "{198.51.100.0/24}" || revoked {
				t.Errorf("a failed replay changed the token: %s revoked %v", ips, revoked)
			}
		})
	}
}

// The newest database finished and deleted a purge and raised a later one for the same key; the restored database still holds the first as
// open. The seed gives both databases such a pair (the ids are random, the key is the same), so every replay meets it: one open purge is left
// for the key, the facts' own.
func TestRestoreReplayOpenPurgeOfTheSameKeyIsFolded(t *testing.T) {
	l := newReplayLab(t)
	var liveID, oldID string
	if err := l.live.super.QueryRow(l.live.ctx, "SELECT id::text FROM ctrlz.analytics_purges WHERE tenant_id = $1 AND masked_at IS NULL", l.live.A.Tenant).Scan(&liveID); err != nil {
		t.Fatal(err)
	}
	if err := l.old.super.QueryRow(l.old.ctx, "SELECT id::text FROM ctrlz.analytics_purges WHERE tenant_id = $1 AND masked_at IS NULL", l.old.A.Tenant).Scan(&oldID); err != nil || oldID == liveID {
		t.Fatalf("the two databases do not hold two different open purges: %s %s %v", oldID, liveID, err)
	}
	l.replay(facts.Options{})
	var ids []string
	rows, err := l.old.super.Query(l.old.ctx, "SELECT id::text FROM ctrlz.analytics_purges WHERE tenant_id = $1 AND masked_at IS NULL", l.old.A.Tenant)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	rows.Close()
	if len(ids) != 1 || ids[0] != liveID {
		t.Errorf("the open purges of A after the replay: %v, want only %s", ids, liveID)
	}
}

// The older open row of a folded pair is the one whose cut the restored ClickHouse still needs: a retention purge after a retention increase
// carries the smaller before_ts in the later row. The facts' row is kept, and takes the greater cuts of the two.
func TestRestoreReplayFoldedPurgeKeepsTheGreaterCuts(t *testing.T) {
	l := newReplayLab(t)
	l.execOld("UPDATE ctrlz.analytics_purges SET before_ts = before_ts + interval '10 days', redo_until = now() + interval '10 days' WHERE tenant_id = $1 AND masked_at IS NULL", l.old.A.Tenant)
	var liveID string
	var oldBefore, oldRedo time.Time
	if err := l.live.super.QueryRow(l.live.ctx, "SELECT id::text FROM ctrlz.analytics_purges WHERE tenant_id = $1 AND masked_at IS NULL", l.live.A.Tenant).Scan(&liveID); err != nil {
		t.Fatal(err)
	}
	if err := l.old.super.QueryRow(l.old.ctx, "SELECT before_ts, redo_until FROM ctrlz.analytics_purges WHERE tenant_id = $1 AND masked_at IS NULL", l.old.A.Tenant).Scan(&oldBefore, &oldRedo); err != nil {
		t.Fatal(err)
	}
	l.replay(facts.Options{})
	var id string
	var before, redo time.Time
	if err := l.old.super.QueryRow(l.old.ctx, "SELECT id::text, before_ts, redo_until FROM ctrlz.analytics_purges WHERE tenant_id = $1 AND masked_at IS NULL", l.old.A.Tenant).Scan(&id, &before, &redo); err != nil {
		t.Fatalf("one open purge of A must be left: %v", err)
	}
	if id != liveID {
		t.Errorf("the open purge of A is %s, want the facts' %s", id, liveID)
	}
	if !before.Equal(oldBefore) || !redo.Equal(oldRedo) {
		t.Errorf("the kept purge has before_ts %v and redo_until %v, want the greater cuts of the older row, %v and %v", before, redo, oldBefore, oldRedo)
	}
}

// A purge row outlives its tenant (migration 0108 has no foreign key to tenants), and the replay keeps it as the facts have it. X is a
// tenant that was erased and purged after the point: the restored database has no row of it, and the facts' open account purge is the only
// instruction that its analytics go. Y has an open purge in both databases under two ids, and its tenant is in neither: the fold of the
// older row may not leave the key with no row at all.
func TestRestoreReplayKeepsThePurgeOfATenantTheRestoredDatabaseDoesNotHave(t *testing.T) {
	l := newReplayLab(t)
	x, y := uuid.NewString(), uuid.NewString()
	const ins = "INSERT INTO ctrlz.analytics_purges (tenant_id, scope, before_ts, reason) VALUES ($1, 'all', now(), 'account')"
	l.execLive(ins, x)
	l.execLive(ins, y)
	l.execOld(ins, y)
	var xLive, yLive string
	if err := l.live.super.QueryRow(l.live.ctx, "SELECT (SELECT id::text FROM ctrlz.analytics_purges WHERE tenant_id = $1), (SELECT id::text FROM ctrlz.analytics_purges WHERE tenant_id = $2)", x, y).Scan(&xLive, &yLive); err != nil {
		t.Fatal(err)
	}
	l.replay(facts.Options{})
	for _, c := range []struct{ name, tenant, want string }{{"X", x, xLive}, {"Y", y, yLive}} {
		var ids []string
		rows, err := l.old.super.Query(l.old.ctx, "SELECT id::text FROM ctrlz.analytics_purges WHERE tenant_id = $1 AND masked_at IS NULL", c.tenant)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				t.Fatal(err)
			}
			ids = append(ids, id)
		}
		rows.Close()
		if len(ids) != 1 || ids[0] != c.want {
			t.Errorf("the open purges of %s after the replay: %v, want only %s", c.name, ids, c.want)
		}
	}
}

// --closing-only removes the password of a user who differs, and the end of a one-time password goes with it: the CHECK users_one_time_password holds a
// password for every expiry, so a replay that kept the end failed as a whole. A had a one-time password at the point and chose their own after it; B
// still has theirs, which is no difference and stays as restored.
func TestRestoreReplayClosingOnlyTakesTheOneTimeExpiryWithThePassword(t *testing.T) {
	l := newReplayLab(t)
	const oneTime = "UPDATE ctrlz.users SET must_reset = true, password_expires_at = '2027-01-01T00:00:00Z' WHERE tenant_id IN ($1, $2)"
	l.execLive(oneTime, l.live.A.Tenant, l.live.B.Tenant)
	l.execOld(oneTime, l.old.A.Tenant, l.old.B.Tenant)
	l.execLive("UPDATE ctrlz.users SET password_hash = 'argon2id$own', must_reset = false, password_expires_at = NULL WHERE tenant_id = $1", l.live.A.Tenant)
	l.replay(facts.Options{ClosingOnly: true})
	userOf := func(tenant any) string {
		var s string
		if err := l.old.super.QueryRow(l.old.ctx, `SELECT concat_ws('/', coalesce(password_hash, '-'), (password_expires_at IS NOT NULL)::text, must_reset::text)
			FROM ctrlz.users WHERE tenant_id = $1`, tenant).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	if got := userOf(l.old.A.Tenant); got != "-/false/true" {
		t.Errorf("A after the replay: %s", got)
	}
	if got := userOf(l.old.B.Tenant); got != "argon2id$seed/true/true" {
		t.Errorf("B after the replay: %s", got)
	}
}
