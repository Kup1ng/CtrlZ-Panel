package catalogtest_test

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store/catalogtest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// The interleavings of the serialization fault test (P3 4.6 item 7, gate condition 8 of P3). Every press is ctrlz_fn.ip_claim_link as the
// tenant role with no retry around it, so an error that the retry of the route would hide is seen here; that retry is tested in
// internal/endpoints/claim_faults_test.go. Each session stays in its transaction until the test commits it, so an interleaving is forced and
// not raced for.

// pressRow answers the outcome and the claim the press moved, "-" when it moved none.
const pressRow = `SELECT outcome || ' ' || COALESCE(moved_claim_id::text, '-') FROM ctrlz_fn.ip_claim_link($1::uuid, $2::inet, gen_random_uuid())`

// What a waiting session waits for, as conditions on its row of pg_locks. The advisory form of one bigint key splits it over classid and
// objid; the pause of the test uses the form of two int4 keys, a space that the claim locks never use.
const (
	onAdvisoryKey = `locktype = 'advisory' AND objsubid = 1 AND ((classid::bigint << 32) | objid::bigint) = hashtextextended($2, 0)`
	onNodesTable  = `locktype = 'relation' AND relation = 'ctrlz.nodes'::regclass`
	onTestPause   = `locktype = 'advisory' AND objsubid = 2 AND classid = 4242 AND objid = 1`
)

// pauseOnInsert stops every insert of a claim on an advisory lock of the test, after the press has taken its locks and released what it
// releases. It is SECURITY DEFINER because the role that inserts has no EXECUTE on the advisory lock functions.
const pauseOnInsert = `
CREATE FUNCTION public.p3_pause_claim() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM pg_catalog.pg_advisory_xact_lock(4242, 1);
  RETURN NEW;
END
$$;
CREATE TRIGGER p3_pause_claim BEFORE INSERT ON ctrlz.ip_claims FOR EACH ROW EXECUTE FUNCTION public.p3_pause_claim()`

// claimRace is the two-tenant harness with Plain DNS on for both seeded Endpoints, and a session that watches the others.
type claimRace struct {
	*harness
	observer *pgx.Conn
}

func newClaimRace(t *testing.T) claimRace {
	t.Helper()
	h := newHarness(t, testpg.Need(t, cluster))
	h.exec(`UPDATE ctrlz.endpoints SET legacy_dns = true WHERE id IN ($1, $2)`, h.A.Endpoint, h.B.Endpoint)
	return claimRace{harness: h, observer: h.fresh()}
}

// session is an open transaction of one tenant as a role, as the press, the delete and the admin range run.
func (r claimRace) session(role string, ids catalogtest.SeedIDs) pgx.Tx {
	r.t.Helper()
	tenant := ids.Tenant.String()
	return r.guardSession(role, &tenant)
}

func (r claimRace) commit(tx pgx.Tx) {
	r.t.Helper()
	if err := tx.Commit(r.ctx); err != nil {
		r.t.Fatal(err)
	}
}

// done runs one claim function in a transaction of its own, commits it and answers its row.
func (r claimRace) done(role string, ids catalogtest.SeedIDs, sql string, args ...any) string {
	r.t.Helper()
	tx := r.session(role, ids)
	out, err := r.outcomeOf(tx, sql, args...)
	if err != nil {
		r.t.Fatalf("%s: %v", sql, err)
	}
	r.commit(tx)
	return out
}

// blocked starts one statement on tx and returns once it waits on a lock (startBlocked).
func (r claimRace) blocked(tx pgx.Tx, what, sql string, args ...any) func() (string, error) {
	r.t.Helper()
	return r.startBlocked(r.observer, tx, what, func() (string, error) { return r.outcomeOf(tx, sql, args...) })
}

// waitsOn fails unless the session of tx waits for the lock that cond describes. A session that waits for another one has passed the lock
// under test.
func (r claimRace) waitsOn(tx pgx.Tx, what, cond string, args ...any) {
	r.t.Helper()
	var n int
	all := append([]any{int(tx.Conn().PgConn().PID())}, args...)
	if err := r.observer.QueryRow(r.ctx, `SELECT count(*) FROM pg_locks WHERE NOT granted AND pid = $1 AND `+cond, all...).Scan(&n); err != nil {
		r.t.Fatal(err)
	}
	if n != 1 {
		r.t.Errorf("%s does not wait where it should: no lock of pg_locks with %s", what, cond)
	}
}

// wantLive fails unless the claims that are not released and overlap cidr are exactly these, each as "A|B cidr state source".
func (r claimRace) wantLive(cidr string, want ...string) {
	r.t.Helper()
	rows, err := r.super.Query(r.ctx, `SELECT CASE tenant_id WHEN $2::uuid THEN 'A' WHEN $3::uuid THEN 'B' ELSE '?' END || ' ' || cidr::text || ' ' || state || ' ' || source
FROM ctrlz.ip_claims WHERE state <> 'released' AND cidr && $1::inet ORDER BY 1`, cidr, r.A.Tenant, r.B.Tenant)
	if err != nil {
		r.t.Fatal(err)
	}
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		r.t.Fatal(err)
	}
	if strings.Join(got, "; ") != strings.Join(want, "; ") {
		r.t.Errorf("claims of %s: %v, want %v", cidr, got, want)
	}
}

// Two tenants press one address that nobody holds. The first is stopped at one point and the second arrives then. At either point and in
// either order there is one active claim at the end, of the press that committed last, and neither press fails. The third point of item 7,
// before the commit, is TestP3TwoTenantsPressingOneAddressLeaveOneActiveClaim.
func TestP3PressesPausedInsideThePressLeaveTheLastCommitHolding(t *testing.T) {
	const addr = "198.51.200.7"
	points := []struct {
		name, waits string
		// stop holds the first press at the point and answers how to let it go.
		stop func(r claimRace) (release func())
	}{
		// After the address lock and before the claim rows, where the press reads the nodes. Mutation: without the address lock in
		// ip_claim_link the second press waits at the nodes too, and not for the address.
		{"after the address lock", onNodesTable, func(r claimRace) func() {
			tx, err := r.fresh().Begin(r.ctx)
			if err != nil {
				r.t.Fatal(err)
			}
			r.t.Cleanup(func() { tx.Rollback(context.Background()) })
			if _, err := tx.Exec(r.ctx, `LOCK TABLE ctrlz.nodes IN ACCESS EXCLUSIVE MODE`); err != nil {
				r.t.Fatal(err)
			}
			return func() { r.commit(tx) }
		}},
		// After the claim rows are locked and before the new claim is written. Mutation: without the address lock the second press reads
		// the address as unheld, waits at the same insert and, once the first committed, breaks ip_claims_no_overlap.
		{"after the row lock", onTestPause, func(r claimRace) func() {
			r.exec(pauseOnInsert)
			holder := r.fresh()
			if _, err := holder.Exec(r.ctx, `SELECT pg_advisory_lock(4242, 1)`); err != nil {
				r.t.Fatal(err)
			}
			return func() {
				if _, err := holder.Exec(r.ctx, `SELECT pg_advisory_unlock(4242, 1)`); err != nil {
					r.t.Fatal(err)
				}
			}
		}},
	}
	for _, p := range points {
		for _, order := range []string{"A first", "B first"} {
			t.Run(p.name+", "+order, func(t *testing.T) {
				r := newClaimRace(t)
				first, second, holds := r.A, r.B, "B"
				if order == "B first" {
					first, second, holds = r.B, r.A, "A"
				}
				release := p.stop(r)
				ft := r.session("tenant", first)
				firstDone := r.blocked(ft, "the first press", pressRow, first.Endpoint, addr)
				r.waitsOn(ft, "the first press", p.waits)
				st := r.session("tenant", second)
				secondDone := r.blocked(st, "the second press", pressRow, second.Endpoint, addr)
				r.waitsOn(st, "the second press", onAdvisoryKey, "ctrlz.ip_claim_addr:"+addr)
				release()
				if out, err := firstDone(); err != nil || out != "active -" {
					t.Fatalf("the first press: %q (%v), want active with no move", out, err)
				}
				r.commit(ft)
				if out, err := secondDone(); err != nil || !strings.HasPrefix(out, "active ") || out == "active -" {
					t.Fatalf("the second press: %q (%v), want active with the first claim moved", out, err)
				}
				r.commit(st)
				r.wantLive(addr, holds+" "+addr+"/32 active link")
			})
		}
	}
}

// A press that races the delete of the same claim gives one consistent outcome, whichever takes the claim row first.
func TestP3PressRacingADeleteOfTheSameClaim(t *testing.T) {
	const (
		addr         = "198.51.205.5"
		releaseClaim = `SELECT outcome FROM ctrlz_fn.ip_claim_release($1::uuid)`
	)
	// held is A holding the address by a committed press, and the claim's id.
	held := func(t *testing.T) (claimRace, uuid.UUID) {
		r := newClaimRace(t)
		if out := r.done("tenant", r.A, pressRow, r.A.Endpoint, addr); out != "active -" {
			t.Fatalf("A's press: %q", out)
		}
		var claim uuid.UUID
		if err := r.super.QueryRow(r.ctx, `SELECT id FROM ctrlz.ip_claims WHERE tenant_id = $1 AND cidr = $2::inet AND state = 'active'`, r.A.Tenant, addr).Scan(&claim); err != nil {
			t.Fatal(err)
		}
		return r, claim
	}
	displaced := func(t *testing.T, r claimRace, claim uuid.UUID, want bool) {
		t.Helper()
		var state string
		var got bool
		if err := r.super.QueryRow(r.ctx, `SELECT state, displaced_at IS NOT NULL FROM ctrlz.ip_claims WHERE id = $1`, claim).Scan(&state, &got); err != nil {
			t.Fatal(err)
		}
		if state != "released" || got != want {
			t.Errorf("the deleted claim is %s, displaced %v; want released, displaced %v", state, got, want)
		}
	}

	// The delete is first: the press waits for the row, finds it released and takes an address nobody holds, so it moves nothing. Mutation:
	// without FOR UPDATE on the claim rows in ip_claim_link the press reads the claim as held and reports that it moved a deleted claim.
	t.Run("delete first, another account presses", func(t *testing.T) {
		r, claim := held(t)
		del := r.session("tenant", r.A)
		if out, err := r.outcomeOf(del, releaseClaim, claim); err != nil || out != "released" {
			t.Fatalf("the delete: %q (%v)", out, err)
		}
		press := r.session("tenant", r.B)
		done := r.blocked(press, "B's press", pressRow, r.B.Endpoint, addr)
		r.commit(del)
		if out, err := done(); err != nil || out != "active -" {
			t.Fatalf("B's press after the delete committed: %q (%v), want active with no move", out, err)
		}
		r.commit(press)
		r.wantLive(addr, "B "+addr+"/32 active link")
		displaced(t, r, claim, false)
	})

	// The press is first: the delete waits for the row and then finds nothing to delete. Mutation: without FOR UPDATE in ip_claim_release it
	// reads the claim as live before it waits, and answers that it released what the press had moved.
	t.Run("press first", func(t *testing.T) {
		r, claim := held(t)
		press := r.session("tenant", r.B)
		if out, err := r.outcomeOf(press, pressRow, r.B.Endpoint, addr); err != nil || out != "active "+claim.String() {
			t.Fatalf("B's press: %q (%v), want active with A's claim moved", out, err)
		}
		del := r.session("tenant", r.A)
		done := r.blocked(del, "A's delete", releaseClaim, claim)
		r.commit(press)
		if out, err := done(); err != nil || out != "not_found" {
			t.Fatalf("A's delete after the press committed: %q (%v), want not_found", out, err)
		}
		r.commit(del)
		r.wantLive(addr, "B "+addr+"/32 active link")
		displaced(t, r, claim, true)
	})

	// The holder presses while its own delete is open: the press waits and then writes a new claim. Mutation: without FOR UPDATE in
	// ip_claim_link it answers already_active for a claim that is gone when both have committed.
	t.Run("delete first, the holder presses", func(t *testing.T) {
		r, claim := held(t)
		del := r.session("tenant", r.A)
		if out, err := r.outcomeOf(del, releaseClaim, claim); err != nil || out != "released" {
			t.Fatalf("the delete: %q (%v)", out, err)
		}
		press := r.session("tenant", r.A)
		done := r.blocked(press, "A's press", pressRow, r.A.Endpoint, addr)
		r.commit(del)
		if out, err := done(); err != nil || out != "active -" {
			t.Fatalf("A's press after its delete committed: %q (%v), want a new active claim", out, err)
		}
		r.commit(press)
		r.wantLive(addr, "A "+addr+"/32 active link")
	})
}

// A press that races ip_claim_admin_add over its address gives one consistent outcome, whichever is first. The range takes no address lock:
// where the two share a claim row the row lock orders them, and where they share none the constraint ip_claims_no_overlap refuses the later
// commit with 23P01, which the routes try once more.
func TestP3PressRacingAnAdminRangeOverItsAddress(t *testing.T) {
	const (
		own      = "198.51.210.5"  // A linked it, so A may have the range, which takes it in
		free     = "198.51.210.77" // nobody holds it
		cidr     = "198.51.210.0/24"
		addRange = `SELECT outcome FROM ctrlz_fn.ip_claim_admin_add($1::uuid, '198.51.210.0/24'::cidr, gen_random_uuid())`
		aRange   = "A " + cidr + " active admin"
	)
	start := func(t *testing.T) claimRace {
		r := newClaimRace(t)
		if out := r.done("tenant", r.A, pressRow, r.A.Endpoint, own); out != "active -" {
			t.Fatalf("A's press: %q", out)
		}
		return r
	}
	excluded := func(t *testing.T, what string, err error) {
		t.Helper()
		if pe := pgErr(err); pe == nil || pe.Code != "23P01" || pe.ConstraintName != "ip_claims_no_overlap" {
			t.Fatalf("%s: %v, want 23P01 ip_claims_no_overlap", what, err)
		}
	}

	// Mutation of the two cases with no shared row: without ip_claims_no_overlap the press and the range both commit and overlap.
	t.Run("range first, unheld address", func(t *testing.T) {
		r := start(t)
		adm := r.session("admin", r.A)
		if out, err := r.outcomeOf(adm, addRange, r.A.Endpoint); err != nil || out != "active" {
			t.Fatalf("the range: %q (%v)", out, err)
		}
		press := r.session("tenant", r.B)
		done := r.blocked(press, "B's press", pressRow, r.B.Endpoint, free)
		r.commit(adm)
		_, err := done()
		excluded(t, "B's press after the range committed", err)
		if err := press.Rollback(r.ctx); err != nil {
			t.Fatal(err)
		}
		if out := r.done("tenant", r.B, pressRow, r.B.Endpoint, free); out != "unavailable -" {
			t.Errorf("B's press tried once more: %q, want unavailable", out)
		}
		r.wantLive(cidr, aRange)
	})

	t.Run("press first, unheld address", func(t *testing.T) {
		r := start(t)
		press := r.session("tenant", r.B)
		if out, err := r.outcomeOf(press, pressRow, r.B.Endpoint, free); err != nil || out != "active -" {
			t.Fatalf("B's press: %q (%v)", out, err)
		}
		adm := r.session("admin", r.A)
		done := r.blocked(adm, "the range", addRange, r.A.Endpoint)
		r.commit(press)
		_, err := done()
		excluded(t, "the range after the press committed", err)
		if err := adm.Rollback(r.ctx); err != nil {
			t.Fatal(err)
		}
		if out := r.done("admin", r.A, addRange, r.A.Endpoint); out != "unavailable" {
			t.Errorf("the range tried once more: %q, want unavailable", out)
		}
		// The refused range released nothing of A: its own address is still linked.
		r.wantLive(cidr, "A "+own+"/32 active link", "B "+free+"/32 active link")
	})

	// Mutation: without FOR UPDATE on the claim rows in ip_claim_link the press moves the claim that the range is taking in and breaks the
	// constraint, instead of reading the range and answering unavailable.
	t.Run("range first, the address the range takes in", func(t *testing.T) {
		r := start(t)
		adm := r.session("admin", r.A)
		if out, err := r.outcomeOf(adm, addRange, r.A.Endpoint); err != nil || out != "active" {
			t.Fatalf("the range: %q (%v)", out, err)
		}
		press := r.session("tenant", r.B)
		done := r.blocked(press, "B's press", pressRow, r.B.Endpoint, own)
		r.commit(adm)
		if out, err := done(); err != nil || out != "unavailable -" {
			t.Fatalf("B's press after the range committed: %q (%v), want unavailable and no error", out, err)
		}
		r.commit(press)
		r.wantLive(cidr, aRange)
	})

	// Mutation: without FOR UPDATE on the claim rows in ip_claim_admin_add the range reads A's claim as still there, passes the proof check and
	// breaks the constraint, instead of answering not_proven.
	t.Run("press first, the address the range takes in", func(t *testing.T) {
		r := start(t)
		press := r.session("tenant", r.B)
		if out, err := r.outcomeOf(press, pressRow, r.B.Endpoint, own); err != nil || !strings.HasPrefix(out, "active ") || out == "active -" {
			t.Fatalf("B's press: %q (%v), want active with A's claim moved", out, err)
		}
		adm := r.session("admin", r.A)
		done := r.blocked(adm, "the range", addRange, r.A.Endpoint)
		r.commit(press)
		if out, err := done(); err != nil || out != "not_proven" {
			t.Fatalf("the range after the press committed: %q (%v), want not_proven", out, err)
		}
		r.commit(adm)
		r.wantLive(cidr, "B "+own+"/32 active link")
	})
}

// E and H of two accounts, each at its limit of one and each pressing from the other's address: both are answered active and neither meets a
// 40P01, with no retry that could hide one. The test holds both claim rows until both presses wait, so that they meet there. Mutation: without
// the SELECT ... FOR UPDATE of ip_claim_link each press locks its own claim first (the release at the limit) and then the other's (the
// move), and Postgres ends one of them with 40P01.
func TestP3CrossedPressesAtTheLimitMeetNoDeadlock(t *testing.T) {
	const x, y = "198.51.220.1", "198.51.220.2"
	for _, order := range []string{"A first", "B first"} {
		t.Run(order, func(t *testing.T) {
			r := newClaimRace(t)
			r.exec(`UPDATE ctrlz.tenant_entitlements SET max_ip_claims = 1 WHERE tenant_id IN ($1, $2)`, r.A.Tenant, r.B.Tenant)
			// The seeded claims would count against a limit of one.
			r.exec(`UPDATE ctrlz.ip_claims SET state = 'released'`)
			for _, c := range []struct {
				ids  catalogtest.SeedIDs
				addr string
			}{{r.A, x}, {r.B, y}} {
				if out := r.done("tenant", c.ids, pressRow, c.ids.Endpoint, c.addr); out != "active -" {
					t.Fatalf("the press of %s: %q", c.addr, out)
				}
			}
			holder, err := r.fresh().Begin(r.ctx)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { holder.Rollback(context.Background()) })
			if _, err := holder.Exec(r.ctx, `SELECT id FROM ctrlz.ip_claims WHERE state = 'active' ORDER BY id FOR UPDATE`); err != nil {
				t.Fatal(err)
			}
			// Each press commits in its own goroutine: the second goes on only when the first has committed.
			press := func(ids catalogtest.SeedIDs, addr string) func() (string, error) {
				tx := r.session("tenant", ids)
				return r.startBlocked(r.observer, tx, "the press of "+addr, func() (string, error) {
					out, err := r.outcomeOf(tx, pressRow, ids.Endpoint, addr)
					if err != nil {
						tx.Rollback(context.Background())
						return out, err
					}
					return out, tx.Commit(r.ctx)
				})
			}
			var waits []func() (string, error)
			if order == "A first" {
				waits = []func() (string, error){press(r.A, y), press(r.B, x)}
			} else {
				waits = []func() (string, error){press(r.B, x), press(r.A, y)}
			}
			r.commit(holder)
			for _, wait := range waits {
				if out, err := wait(); err != nil || !strings.HasPrefix(out, "active ") {
					t.Errorf("a crossed press at the limit: %q (%v), want active", out, err)
				}
			}
			r.wantLive("198.51.220.0/24", "A "+y+"/32 active link", "B "+x+"/32 active link")
		})
	}
}
