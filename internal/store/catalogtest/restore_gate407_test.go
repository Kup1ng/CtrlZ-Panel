package catalogtest_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/facts"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// A restore with no facts (a new server, restoring to the end of the WAL) replays nothing, but the archive may end before the server was
// lost: every session, refresh token, admin session, one-time code and ticket of it ends, and with --stale-facts or --closing-only its
// active claims are released, a suspended one staying suspended (T407-backup-C2 and S1). Both tenants are asked. Mutations: the
// facts-free path running no statement; a claim released without a flag; the suspended claim released; a session or ticket left open; a
// waiting change of number left open, or ended with no notice or account audit row; an ended one rewritten.
func TestRestoreWithNoFactsEndsWhatWasOpen(t *testing.T) {
	for _, tc := range []struct {
		name  string
		o     facts.Options
		wantA string
	}{
		{"no flag", facts.Options{}, "active"},
		{"stale facts", facts.Options{Stale: true}, "released"},
		{"closing only", facts.Options{ClosingOnly: true}, "released"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, testpg.Need(t, cluster))
			h.exec("UPDATE ctrlz.ip_claims SET state = 'suspended' WHERE id = $1", h.B.Claim)
			// created_at has no default since 0021 (a column of the application clock), so an insert names it.
			h.exec("INSERT INTO ctrlz.admin_sessions (admin_id, token_hash, idle_expires_at, absolute_expires_at, created_at) VALUES ('00000000-0000-7000-8000-0000000000e1', '\\x0a', now() + interval '1 hour', now() + interval '8 hours', now())")
			open := func(q string) int {
				t.Helper()
				var n int
				if err := h.super.QueryRow(h.ctx, q).Scan(&n); err != nil {
					t.Fatalf("%s: %v", q, err)
				}
				return n
			}
			// A change of number that waits for a person of each tenant; the seed's own, applied, is history and stays as it is.
			h.exec(`INSERT INTO ctrlz.admin_phone_changes (tenant_id, id, user_id, new_phone_e164, apply_after)
  SELECT tenant_id, gen_random_uuid(), user_id, '+989144440000', now() + interval '73 hours' FROM ctrlz.admin_phone_changes`)
			queries := []string{
				"SELECT count(*) FROM ctrlz.sessions WHERE revoked_at IS NULL",
				"SELECT count(*) FROM ctrlz.refresh_tokens WHERE revoked_at IS NULL",
				"SELECT count(*) FROM ctrlz.admin_sessions WHERE revoked_at IS NULL",
				"SELECT count(*) FROM ctrlz.otp_challenges WHERE consumed_at IS NULL",
				"SELECT count(*) FROM ctrlz.auth_tickets",
				"SELECT count(*) FROM ctrlz.admin_phone_changes WHERE ended_at IS NULL",
			}
			for _, q := range queries {
				if open(q) == 0 {
					t.Fatalf("the seed has nothing for %q: the case proves nothing", q)
				}
			}
			rep, err := facts.End(h.ctx, psqlIn{db: h.db.Name}, tc.o)
			if err != nil {
				t.Fatal(err)
			}
			for _, q := range queries {
				if n := open(q); n != 0 {
					t.Errorf("%s: %d left open", q, n)
				}
			}
			for claim, want := range map[string]string{h.A.Claim.String(): tc.wantA, h.B.Claim.String(): "suspended"} {
				var got string
				if err := h.super.QueryRow(h.ctx, "SELECT state FROM ctrlz.ip_claims WHERE id = $1", claim).Scan(&got); err != nil || got != want {
					t.Errorf("claim %s: %q %v, want %s", claim, got, err, want)
				}
			}
			for _, tenant := range []uuid.UUID{h.A.Tenant, h.B.Tenant} {
				for q, want := range map[string]int{
					"SELECT count(*) FROM ctrlz.admin_phone_changes WHERE tenant_id = $1 AND outcome = 'cancelled_system'":                   1,
					"SELECT count(*) FROM ctrlz.admin_phone_changes WHERE tenant_id = $1 AND outcome = 'applied'":                            1,
					"SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'admin_phone_change_ended'":                    1,
					"SELECT count(*) FROM ctrlz.tenant_audit_log WHERE tenant_id = $1 AND action = 'phone.admin_cancel' AND user_id IS NULL": 1,
				} {
					var n int
					if err := h.super.QueryRow(h.ctx, q, tenant).Scan(&n); err != nil || n != want {
						t.Errorf("%s: %d %v, want %d", q, n, err, want)
					}
				}
			}
			counts := map[string]int64{}
			for _, c := range rep.Counts {
				counts[c.Rule] = c.N
			}
			released := int64(0)
			if tc.wantA == "released" {
				released = 1
			}
			// Two tenants' sessions and refresh tokens.
			if counts["sessions_ended"] != 2 || counts["refresh_tokens_ended"] != 2 || counts["admin_sessions_ended"] != 1 || counts["claims_released"] != released || counts["phone_changes_ended"] != 2 {
				t.Errorf("the counts printed: %v", counts)
			}
		})
	}
}

// A device's own log level that was cleared after the point stays cleared, so its queries are not logged again against the word of its
// owner; with --closing-only the device is recorded at the stricter of what the two states would record, a side with no level of its own
// counting as its Endpoint's (T407-backup-S2). Tenant B's client keeps its own level. Mutations: the facts carrying only clients that have a
// level; a normal run writing only a level that is not NULL; closing-only taking the stricter of the two explicit values alone.
func TestRestoreReplayKeepsAClearedClientLevel(t *testing.T) {
	// "-" is NULL, a client with no level of its own. The Endpoint's level is the same in both databases unless the case says otherwise.
	for _, tc := range []struct {
		name                       string
		oldClient, liveClient      string
		oldEndpoint, liveEndpoint  string
		wantNormal, wantClosingOld string
	}{
		{"cleared, and the Endpoint then turned off", "full", "-", "full", "none", "-", "-"},
		{"cleared under a looser Endpoint", "none", "-", "full", "full", "-", "none"},
		{"set after the point, stricter than the Endpoint", "-", "none", "some", "some", "none", "none"},
		{"set after the point, looser than the Endpoint", "-", "full", "some", "some", "full", "-"},
	} {
		for _, closing := range []bool{false, true} {
			want, mode := tc.wantNormal, "normal"
			if closing {
				want, mode = tc.wantClosingOld, "closing only"
			}
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				l := newReplayLab(t)
				level := func(s string) any {
					if s == "-" {
						return nil
					}
					return s
				}
				clientID := "00000000-0000-7000-8000-000000000171"
				for _, exec := range []func(string, ...any){l.execLive, l.execOld} {
					exec("UPDATE ctrlz.clients SET id = $1 WHERE tenant_id = $2", clientID, l.live.A.Tenant)
					exec("UPDATE ctrlz.clients SET id = '00000000-0000-7000-8000-000000000172', analytics_level = 'some' WHERE tenant_id = $1", l.live.B.Tenant)
				}
				l.execOld("UPDATE ctrlz.clients SET analytics_level = $1 WHERE tenant_id = $2", level(tc.oldClient), l.live.A.Tenant)
				l.execLive("UPDATE ctrlz.clients SET analytics_level = $1 WHERE tenant_id = $2", level(tc.liveClient), l.live.A.Tenant)
				l.execOld("UPDATE ctrlz.endpoints SET analytics_level = $1 WHERE tenant_id = $2", tc.oldEndpoint, l.live.A.Tenant)
				l.execLive("UPDATE ctrlz.endpoints SET analytics_level = $1 WHERE tenant_id = $2", tc.liveEndpoint, l.live.A.Tenant)
				l.replay(facts.Options{ClosingOnly: closing})
				var a, b string
				err := l.old.super.QueryRow(l.old.ctx, `SELECT coalesce((SELECT analytics_level FROM ctrlz.clients WHERE tenant_id = $1), '-'),
  coalesce((SELECT analytics_level FROM ctrlz.clients WHERE tenant_id = $2), '-')`, l.old.A.Tenant, l.old.B.Tenant).Scan(&a, &b)
				if err != nil {
					t.Fatal(err)
				}
				if a != want || b != "some" {
					t.Errorf("after the replay: A %q, B %q; want %q and \"some\"", a, b, want)
				}
			})
		}
	}
}

// A share link or download link whose uses were spent after the point stays dead, and one that was used and is still live keeps its count
// (T407-backup-S3). Tenant B's links keep theirs. Mutations: a filter without uses < max_uses (the spent link comes back open); the count
// not written; the restored count written over a greater one.
func TestRestoreReplayKeepsSpentAndUsedLinksSo(t *testing.T) {
	for _, closing := range []bool{false, true} {
		for _, spent := range []bool{true, false} {
			name := map[bool]string{true: "spent", false: "used"}[spent] + map[bool]string{true: "/closing only", false: "/normal"}[closing]
			t.Run(name, func(t *testing.T) {
				l := newReplayLab(t)
				for _, exec := range []func(string, ...any){l.execLive, l.execOld} {
					exec("UPDATE ctrlz.profile_download_tokens SET via_share_id = NULL")
					for _, tbl := range []string{"setup_share_tokens", "profile_download_tokens"} {
						exec("UPDATE ctrlz."+tbl+" SET id = '00000000-0000-7000-8000-0000000001d1' WHERE tenant_id = $1", l.live.A.Tenant)
						exec("UPDATE ctrlz."+tbl+" SET id = '00000000-0000-7000-8000-0000000001d2', uses = 1 WHERE tenant_id = $1", l.live.B.Tenant)
					}
				}
				after := "1"
				if spent {
					after = "max_uses"
				}
				for _, tbl := range []string{"setup_share_tokens", "profile_download_tokens"} {
					l.execLive("UPDATE ctrlz."+tbl+" SET uses = "+after+" WHERE tenant_id = $1", l.live.A.Tenant)
				}
				l.replay(facts.Options{ClosingOnly: closing})
				var share, download string
				read := func(tenant any) {
					t.Helper()
					// What internal/store would still open: not revoked, uses left.
					err := l.old.super.QueryRow(l.old.ctx, `SELECT
  coalesce((SELECT uses::text FROM ctrlz.setup_share_tokens WHERE tenant_id = $1 AND revoked_at IS NULL AND uses < max_uses), 'dead'),
  coalesce((SELECT uses::text FROM ctrlz.profile_download_tokens WHERE tenant_id = $1 AND uses < max_uses), 'dead')`, tenant).Scan(&share, &download)
					if err != nil {
						t.Fatal(err)
					}
				}
				want := "1"
				if spent {
					want = "dead"
				}
				read(l.old.A.Tenant)
				if share != want || download != want {
					t.Errorf("A's links after the replay: share %s, download %s; want %s", share, download, want)
				}
				read(l.old.B.Tenant)
				if share != "1" || download != "1" {
					t.Errorf("B's links after the replay: share %s, download %s; want 1", share, download)
				}
			})
		}
	}
}

// --closing-only does not carry a removal from the protected, infrastructure or never-redirect list that was made after the point: a stolen
// admin session would otherwise keep what it opened, although the owner restored to undo it (T407-backup-S5). A normal run carries it, and a
// removal that the point already had stays in both. Mutations: the insert taking every row of the facts in closing-only; the insert leaving
// every removal out; the run naming nothing.
func TestRestoreReplayClosingOnlyKeepsNamesOnTheLists(t *testing.T) {
	for _, closing := range []bool{false, true} {
		t.Run(map[bool]string{false: "normal", true: "closing only"}[closing], func(t *testing.T) {
			l := newReplayLab(t)
			const at = "INSERT INTO ctrlz.catalog_overrides (id, target, key, op) VALUES ('00000000-0000-7000-8000-0000000001e1', 'protected', 'old.example.ir', 'remove')"
			l.execLive(at)
			l.execOld(at)
			for i, target := range []string{"protected", "infra_denylist", "no_redirect"} {
				l.execLive(fmt.Sprintf("INSERT INTO ctrlz.catalog_overrides (id, target, key, op) VALUES ('00000000-0000-7000-8000-0000000001f%d', $1, 'bank.example.ir', 'remove')", i), target)
			}
			rep := l.replay(facts.Options{ClosingOnly: closing})
			var got string
			err := l.old.super.QueryRow(l.old.ctx, `SELECT coalesce(string_agg(target || ' ' || key || ' ' || op, ',' ORDER BY target, key), '') FROM ctrlz.catalog_overrides
 WHERE key IN ('bank.example.ir', 'old.example.ir') AND op = 'remove'`).Scan(&got)
			if err != nil {
				t.Fatal(err)
			}
			want := "infra_denylist bank.example.ir remove,no_redirect bank.example.ir remove,protected bank.example.ir remove,protected old.example.ir remove"
			named := 0
			if closing {
				want = "protected old.example.ir remove"
				named = 3
			}
			if got != want {
				t.Errorf("removals after the replay: %q, want %q", got, want)
			}
			n := 0
			for _, c := range rep.Counts {
				if c.Rule == "list_removal_left_out" {
					n++
				}
			}
			if n != named {
				t.Errorf("%d removals named, want %d: %v", n, named, rep.Counts)
			}
		})
	}
}

// A restore to a point before an account existed must not bring back the invitation the person registered with, used no more and with their
// number, once they have erased the account: the restored database has no tenant to find it through, and the newest one has no invitation
// (T407-admin-S1). With --stale-facts the facts may be older than the invitation, and it stays. Mutations: the delete of the invitations
// that the facts lack removed; the delete run with stale facts; the delete skipped when the facts hold no invitation at all.
func TestRestoreReplayRemovesAnInviteOfAPersonErasedBeforeTheyExistedAtThePoint(t *testing.T) {
	for _, tc := range []struct {
		name string
		o    facts.Options
		want string
	}{
		{"normal", facts.Options{}, "0/1"},
		{"closing only", facts.Options{ClosingOnly: true}, "0/1"},
		{"stale facts", facts.Options{Stale: true}, "1/1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newReplayLab(t)
			const insert = "INSERT INTO ctrlz.invites (id, token_hash, phone_e164, expires_at) VALUES ($1, sha256(uuid_send($1)), $2, now() + interval '20 days')"
			// At the point: an open invitation to a person with no account, and one that the newest database still has. The person
			// registered and erased their account since, so the newest database holds neither the invitation nor a tenant for them.
			gone, kept := uuid.New(), uuid.New()
			l.execOld(insert, gone, "+989143330001")
			l.execOld(insert, kept, "+989143330002")
			l.execLive(insert, kept, "+989143330002")
			l.replay(tc.o)
			got := l.old.str("SELECT (SELECT count(*) FROM ctrlz.invites WHERE phone_e164 = '+989143330001')::text || '/' || (SELECT count(*) FROM ctrlz.invites WHERE phone_e164 = '+989143330002')::text")
			if got != tc.want {
				t.Errorf("invitations of the erased person / of the other after the replay: %s, want %s", got, tc.want)
			}

			// A newest database with no invitation at all: the one erased invitation is exactly that case.
			l.execLive("DELETE FROM ctrlz.invites")
			l.execOld(insert, uuid.New(), "+989143330003")
			l.replay(tc.o)
			left := l.old.str("SELECT count(*)::text FROM ctrlz.invites WHERE phone_e164 = '+989143330003'")
			if wantLeft := map[bool]string{true: "1", false: "0"}[tc.o.Stale]; left != wantLeft {
				t.Errorf("with no invitation in the facts: %s left, want %s", left, wantLeft)
			}
		})
	}
}

// The facts go into the database in as many statements as they need: the rows of clients grow with what nodes report, and one jsonb array
// of all of them passes PostgreSQL's limit on a large system, at step 8 with the data already moved aside. The real server takes the
// several statements of one replay as one transaction, and both tenants' cleared levels come back cleared. Mutations: one literal for all
// (the count of statements); a statement of the facts that replaces the ones before it or is not read by the replay.
func TestRestoreReplayTakesFactsInSeveralStatements(t *testing.T) {
	l := newReplayLab(t)
	ids := []string{"00000000-0000-7000-8000-000000000171", "00000000-0000-7000-8000-000000000172"}
	for _, exec := range []func(string, ...any){l.execLive, l.execOld} {
		exec("UPDATE ctrlz.clients SET id = $1 WHERE tenant_id = $2", ids[0], l.live.A.Tenant)
		exec("UPDATE ctrlz.clients SET id = $1 WHERE tenant_id = $2", ids[1], l.live.B.Tenant)
	}
	l.execOld("UPDATE ctrlz.clients SET analytics_level = 'full'")
	l.execLive("UPDATE ctrlz.clients SET analytics_level = NULL")
	l.execLive(`INSERT INTO ctrlz.clients (tenant_id, endpoint_id, label, profile_id)
		SELECT $1, $2, 'bulk-' || g, $3 FROM generate_series(1, 12000) g`, l.live.A.Tenant, l.live.A.Endpoint, l.live.A.Profile)

	f, err := facts.Take(l.live.ctx, psqlIn{db: l.live.db.Name})
	if err != nil {
		t.Fatal(err)
	}
	script, err := facts.BuildReplay(f, facts.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(script, "INSERT INTO facts "); n < 3 {
		t.Fatalf("%d statements for %d clients", n, len(f.Rows["clients"]))
	}
	if _, err := facts.Replay(l.old.ctx, psqlIn{db: l.old.db.Name}, f, facts.Options{}); err != nil {
		t.Fatalf("replay: %v", err)
	}
	for tenant, id := range map[any]string{l.old.A.Tenant: ids[0], l.old.B.Tenant: ids[1]} {
		var level string
		if err := l.old.super.QueryRow(l.old.ctx, "SELECT coalesce(analytics_level, '-') FROM ctrlz.clients WHERE tenant_id = $1 AND id = $2", tenant, id).Scan(&level); err != nil || level != "-" {
			t.Errorf("client %s: level %q %v, want cleared", id, level, err)
		}
	}
}
