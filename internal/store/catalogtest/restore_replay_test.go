package catalogtest_test

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/facts"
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
	return &replayLab{live: newHarness(t, c), old: newHarness(t, c)}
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
