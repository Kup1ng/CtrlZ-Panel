// Package dbtest runs the periodic jobs of P4 (docs/specs/p4-nodes.md 8) over a real, migrated database as ctrlz_worker. It is a
// package of its own because its TestMain starts a container, which the unit tests of internal/worker/periodic must not need.
//
// Every test has two tenants (the seed's A and B) and checks that a job writes for the tenant whose state asked for it and
// leaves the other's rows and digests as they were.
package dbtest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/authtest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
	"github.com/Kup1ng/CtrlZ-Panel/internal/worker/periodic"
)

var cluster *testpg.Cluster

func TestMain(m *testing.M) {
	os.Exit(testpg.RunMain(m, func(c *testpg.Cluster) { cluster = c }))
}

// The seed's two active nodes (internal/store/catalogtest/seed.go).
const (
	seedNode1 = "00000000-0000-7000-8000-0000000000c1"
	seedNode2 = "00000000-0000-7000-8000-0000000000c2"
)

// resolver answers from a table; a host with no entry fails.
type resolver struct {
	mu   sync.Mutex
	by   map[string][]netip.Addr
	fail map[string]bool
	// onLookup, when set, runs while a host is being resolved: a tenant's change between the read of the work and the write.
	onLookup func(host string)
}

func (r *resolver) Lookup(_ context.Context, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.onLookup != nil {
		r.onLookup(host)
	}
	if r.fail[host] {
		return nil, errors.New("the lookup failed")
	}
	return r.by[host], nil
}

// budget lets a number of claim requests through and then refuses.
type budget struct {
	mu    sync.Mutex
	left  int
	asked []uuid.UUID
}

func (b *budget) Allow(_ context.Context, tenant uuid.UUID) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.asked = append(b.asked, tenant)
	if b.left <= 0 {
		return false, nil
	}
	b.left--
	return true, nil
}

type blobs struct {
	mu   sync.Mutex
	gone [][]byte
	// probe, when set, runs on every Delete and its answer is kept in locked: whether the log lock was held at that moment.
	probe  func() bool
	locked []bool
	// fail, when set, is what every Delete answers: a file that will not go.
	fail error
	// failFor, when set, makes the Delete of the hashes it names fail and no other.
	failFor func(h []byte) bool
}

func (b *blobs) Delete(h []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.gone = append(b.gone, append([]byte(nil), h...))
	if b.probe != nil {
		b.locked = append(b.locked, b.probe())
	}
	if b.failFor != nil && b.failFor(h) {
		return errors.New("the file will not go")
	}
	return b.fail
}

type rig struct {
	t      *testing.T
	env    *authtest.Env
	runner *periodic.Runner
	res    *resolver
	bud    *budget
	blobs  *blobs
}

func newRig(t *testing.T) *rig {
	t.Helper()
	env := authtest.New(t, cluster)
	r := &rig{t: t, env: env, res: &resolver{by: map[string][]netip.Addr{}, fail: map[string]bool{}}, bud: &budget{left: 100}, blobs: &blobs{}}
	r.runner = r.newRunner(nil)
	return r
}

// newRunner builds a Runner on the rig's database. A new Runner is what a restart of the worker gives, and so what forgets the
// cleanup's memory of the UTC day (C4-r1-4); now is its clock, nil for the application clock.
func (r *rig) newRunner(now func() time.Time) *periodic.Runner {
	r.t.Helper()
	runner, err := periodic.New(periodic.Config{
		Store: r.env.Worker(r.t), Log: slog.New(slog.NewJSONHandler(io.Discard, nil)), Now: now,
		Resolver: r.res, Blobs: r.blobs, Page: 1, Batch: 2, // one tenant per read and two rows per batch: the paging is exercised
	})
	if err != nil {
		r.t.Fatal(err)
	}
	return runner
}

func (r *rig) run(j periodic.Job) {
	r.t.Helper()
	if err := r.runner.RunJob(r.env.Ctx, j); err != nil {
		r.t.Fatalf("%s: %v", j, err)
	}
}

func (r *rig) count(sql string, args ...any) int {
	r.t.Helper()
	var n int
	if err := r.env.DB.Scan(r.env.Ctx, sql, args, &n); err != nil {
		r.t.Fatal(err)
	}
	return n
}

func addrs(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

// ---------------------------------------------------------------------------
// DDNS.

// The host of tenant A answers with a public address, an injected one and a private one; B's host answers with another
// public address. A's pass writes A's address and only A's, B's writes B's, the injected answer raises an alert and is never
// written, and each tenant's Endpoint record is marked for the compiler.
func TestDDNSWritesThePublicAnswersOfEachTenantsOwnHostsOnly(t *testing.T) {
	r := newRig(t)
	a, b := r.env.A, r.env.B
	r.env.Exec(t, `UPDATE ctrlz.endpoints SET authorize_ddns = true`)
	r.env.Exec(t, `DELETE FROM ctrlz.policy_outbox`)
	r.res.by["home1.example.test"] = addrs("8.8.8.8", "10.10.34.5", "192.168.1.1")
	r.res.by["home2.example.test"] = addrs("9.9.9.9")

	r.run(periodic.JobDDNS)

	if r.count(`SELECT count(*) FROM ctrlz.authorized_ips WHERE tenant_id = $1 AND source = 'ddns' AND cidr = '8.8.8.8/32'`, a.Tenant) != 1 ||
		r.count(`SELECT count(*) FROM ctrlz.authorized_ips WHERE tenant_id = $1 AND source = 'ddns' AND cidr = '9.9.9.9/32'`, b.Tenant) != 1 {
		t.Fatal("a tenant's own host address was not written")
	}
	if r.count(`SELECT count(*) FROM ctrlz.authorized_ips WHERE source = 'ddns' AND tenant_id = $1 AND cidr = '9.9.9.9/32'`, a.Tenant) != 0 ||
		r.count(`SELECT count(*) FROM ctrlz.authorized_ips WHERE source = 'ddns' AND tenant_id = $1 AND cidr = '8.8.8.8/32'`, b.Tenant) != 0 {
		t.Fatal("an address crossed to the other tenant")
	}
	if r.count(`SELECT count(*) FROM ctrlz.authorized_ips WHERE cidr IN ('10.10.34.5/32', '192.168.1.1/32')`) != 0 {
		t.Fatal("a non-public answer was written")
	}
	// The seed's row of the host (198.51.N.0/24) is not among the answers: the host answered without it, so it goes.
	if r.count(`SELECT count(*) FROM ctrlz.authorized_ips WHERE tenant_id = $1 AND cidr = '198.51.1.0/24'`, a.Tenant) != 0 {
		t.Error("a row the host no longer answers with stayed")
	}
	if r.count(`SELECT count(*) FROM ctrlz.alerts WHERE kind = 'periodic' AND params ->> 'reason' = 'ddns_injected'`) != 1 {
		t.Error("the injected answer raised no alert, or raised it twice")
	}
	for _, tenant := range []uuid.UUID{a.Tenant, b.Tenant} {
		if r.count(`SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1 AND aggregate_type = 'endpoint_set'`, tenant) == 0 {
			t.Errorf("tenant %v: the Endpoint record was not marked", tenant)
		}
	}
	if r.count(`SELECT count(*) FROM ctrlz.endpoint_ddns_hosts WHERE tenant_id = $1 AND last_resolved_at IS NOT NULL AND last_error IS NULL AND last_ips = ARRAY['8.8.8.8']::inet[]`, a.Tenant) != 1 {
		t.Error("the host's last answer was not recorded")
	}

	// The host moves: the old address goes, the new one comes, once, and a repeat pass changes nothing.
	r.res.by["home1.example.test"] = addrs("1.1.1.1")
	r.run(periodic.JobDDNS)
	r.env.Exec(t, `DELETE FROM ctrlz.policy_outbox`)
	r.run(periodic.JobDDNS)
	if r.count(`SELECT count(*) FROM ctrlz.authorized_ips WHERE tenant_id = $1 AND source = 'ddns'`, a.Tenant) != 1 ||
		r.count(`SELECT count(*) FROM ctrlz.authorized_ips WHERE tenant_id = $1 AND source = 'ddns' AND cidr = '1.1.1.1/32'`, a.Tenant) != 1 {
		t.Error("the moved host's rows are not exactly its new address")
	}
	if r.count(`SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1`, a.Tenant) != 0 {
		t.Error("a pass that changed nothing marked the Endpoint")
	}
}

// A failed lookup changes nothing (an outage of the resolver is not an answer), an empty answer changes nothing, and more
// than twenty public addresses change nothing and alert.
func TestDDNSChangesNothingOnAFailedEmptyOrCrowdedAnswer(t *testing.T) {
	r := newRig(t)
	a := r.env.A
	r.env.Exec(t, `UPDATE ctrlz.endpoints SET authorize_ddns = true`)
	r.res.by["home1.example.test"] = addrs("8.8.8.8")
	r.run(periodic.JobDDNS)
	rows := r.count(`SELECT count(*) FROM ctrlz.authorized_ips WHERE tenant_id = $1`, a.Tenant)

	r.res.fail["home1.example.test"] = true
	r.run(periodic.JobDDNS)
	delete(r.res.fail, "home1.example.test")
	r.res.by["home1.example.test"] = nil
	r.run(periodic.JobDDNS)
	var many []netip.Addr
	for i := 0; i < 21; i++ {
		many = append(many, netip.AddrFrom4([4]byte{8, 8, byte(i), 1}))
	}
	r.res.by["home1.example.test"] = many
	r.run(periodic.JobDDNS)

	if got := r.count(`SELECT count(*) FROM ctrlz.authorized_ips WHERE tenant_id = $1`, a.Tenant); got != rows {
		t.Fatalf("rows %d, want %d: a bad answer changed the Endpoint", got, rows)
	}
	if r.count(`SELECT count(*) FROM ctrlz.endpoint_ddns_hosts WHERE tenant_id = $1 AND last_error = 'too_many' AND last_ips = ARRAY['8.8.8.8']::inet[]`, a.Tenant) != 1 {
		t.Error("the failure was not recorded beside the last good answer")
	}
	if r.count(`SELECT count(*) FROM ctrlz.alerts WHERE kind = 'periodic' AND params ->> 'reason' = 'ddns_too_many'`) != 1 {
		t.Error("no alert for the crowded answer")
	}
}

// A host of an Endpoint with authorize_ddns off is neither resolved nor written, and a lookup that has failed for more than 24 h
// alerts.
func TestDDNSLeavesAnEndpointWithTheFlagOffAndAlertsOnAStaleHost(t *testing.T) {
	r := newRig(t)
	a, b := r.env.A, r.env.B
	r.env.Exec(t, `UPDATE ctrlz.endpoints SET authorize_ddns = true WHERE tenant_id = $1`, a.Tenant) // B's stays off
	r.env.Exec(t, `UPDATE ctrlz.endpoint_ddns_hosts SET created_at = now() - interval '2 days' WHERE tenant_id = $1`, a.Tenant)
	r.res.fail["home1.example.test"] = true
	r.res.by["home2.example.test"] = addrs("9.9.9.9")
	r.run(periodic.JobDDNS)
	if r.count(`SELECT count(*) FROM ctrlz.authorized_ips WHERE tenant_id = $1 AND source = 'ddns'`, b.Tenant) != 0 {
		t.Error("an Endpoint with the flag off was written")
	}
	if r.count(`SELECT count(*) FROM ctrlz.alerts WHERE kind = 'periodic' AND params ->> 'reason' = 'ddns_lookup_stale'`) != 1 {
		t.Error("a host with no answer for two days raised no alert")
	}
}

// ---------------------------------------------------------------------------
// The rest.

func (r *rig) enrolment(state, expires, extra string, node any) {
	r.t.Helper()
	r.env.Exec(r.t, `INSERT INTO ctrlz.node_enrollments (token_hash, expires_at, bound_ip, state, enrolled_at, node_id`+extra+`)
		VALUES (sha256(convert_to(gen_random_uuid()::text, 'UTF8')), now() + $1::interval, '198.51.100.1', $2, now() - interval '25 hours', $3`+valuesOf(extra)+`)`,
		expires, state, node)
}

func valuesOf(extra string) string {
	if extra == "" {
		return ""
	}
	return `, '\x30'::bytea`
}

func TestEnrollmentsExpireAndAreSweptAWeekLater(t *testing.T) {
	r := newRig(t)
	// A node that was revoked: its approved enrolment with no certificate goes, where an active node's stays.
	r.env.Exec(t, `INSERT INTO ctrlz.nodes (id, slot, name) VALUES ('00000000-0000-7000-8000-0000000000c9', 3, 'gone')`)
	// A status moves pending, active, revoked and no shorter (migration 0100), so the node goes through active.
	r.env.Exec(t, `UPDATE ctrlz.nodes SET status = 'active' WHERE id = '00000000-0000-7000-8000-0000000000c9'`)
	r.env.Exec(t, `UPDATE ctrlz.nodes SET status = 'revoked' WHERE id = '00000000-0000-7000-8000-0000000000c9'`)

	r.enrolment("issued", "-1 minute", "", nil)                                    // expired
	r.enrolment("issued", "10 minutes", "", nil)                                   // stays
	r.enrolment("pending_approval", "1 day", "", nil)                              // enrolled 25 h ago: expired
	r.enrolment("expired", "-8 days", "", nil)                                     // deleted
	r.enrolment("expired", "-1 day", "", nil)                                      // stays
	r.enrolment("rejected", "-8 days", "", nil)                                    // deleted
	r.enrolment("approved", "-8 days", ", cert_der", seedNode1)                    // issued by Poll: deleted
	r.enrolment("approved", "-8 days", "", seedNode1)                              // the agent still polls: stays
	r.enrolment("approved", "-8 days", "", "00000000-0000-7000-8000-0000000000c9") // its node was revoked: deleted

	r.run(periodic.JobEnrollments)

	want := map[string]int{"issued": 1, "pending_approval": 0, "expired": 3, "rejected": 0, "approved": 1}
	for state, n := range want {
		if got := r.count(`SELECT count(*) FROM ctrlz.node_enrollments WHERE state = $1`, state); got != n {
			t.Errorf("%s: %d rows, want %d", state, got, n)
		}
	}
}

func TestFreeCountersAreSweptAfterThirtyDays(t *testing.T) {
	r := newRig(t)
	for _, node := range []string{seedNode1, seedNode2} {
		r.env.Exec(t, `INSERT INTO ctrlz.free_dns_counters (node_id, bucket_start, protocol, outcome, rcode, count)
			VALUES ($1, now() - interval '31 days', 'udp', 'answered', 0, 5), ($1, now() - interval '1 hour', 'udp', 'answered', 0, 5)`, node)
		r.env.Exec(t, `INSERT INTO ctrlz.free_dns_counter_batches (node_id, batch_id, bucket_start, received_at)
			VALUES ($1, 1, now() - interval '31 days', now() - interval '31 days'), ($1, 2, now() - interval '1 hour', now() - interval '1 hour')`, node)
	}
	r.run(periodic.JobCounters)
	if r.count(`SELECT count(*) FROM ctrlz.free_dns_counters`) != 2 || r.count(`SELECT count(*) FROM ctrlz.free_dns_counter_batches`) != 2 {
		t.Error("the old rows stayed or the new ones went")
	}
}

// A's rule is past its expiry and B's is not: A's goes, with a step of the version of its profile and no outbox row, and B's
// rows and version are as they were.
func TestExpiredRulesAreDeletedPerTenantWithTheProfileVersionStepped(t *testing.T) {
	r := newRig(t)
	a, b := r.env.A, r.env.B
	r.env.Exec(t, `UPDATE ctrlz.rules SET expires_at = now() - interval '1 hour' WHERE tenant_id = $1`, a.Tenant)
	r.env.Exec(t, `UPDATE ctrlz.rules SET expires_at = now() + interval '1 hour' WHERE tenant_id = $1`, b.Tenant)
	r.env.Exec(t, `DELETE FROM ctrlz.policy_outbox`)
	va := r.count(`SELECT version FROM ctrlz.profiles WHERE id = $1`, a.Profile)
	vb := r.count(`SELECT version FROM ctrlz.profiles WHERE id = $1`, b.Profile)

	r.run(periodic.JobRules)

	if r.count(`SELECT count(*) FROM ctrlz.rules WHERE tenant_id = $1`, a.Tenant) != 0 {
		t.Error("A's expired rule stayed")
	}
	if r.count(`SELECT count(*) FROM ctrlz.rules WHERE tenant_id = $1`, b.Tenant) != 1 {
		t.Error("B's live rule went")
	}
	if r.count(`SELECT version FROM ctrlz.profiles WHERE id = $1`, a.Profile) != va+1 {
		t.Error("the version of A's profile was not stepped")
	}
	if r.count(`SELECT version FROM ctrlz.profiles WHERE id = $1`, b.Profile) != vb {
		t.Error("B's profile version moved")
	}
	if r.count(`SELECT count(*) FROM ctrlz.policy_outbox`) != 0 {
		t.Error("the purge wrote an outbox row")
	}
}

// Only a tenant that has a schedule window is marked.
func TestScheduleHorizonMarksTheTenantsThatHaveAWindow(t *testing.T) {
	r := newRig(t)
	a, b := r.env.A, r.env.B
	r.env.Exec(t, `DELETE FROM ctrlz.schedule_windows WHERE tenant_id = $1`, b.Tenant)
	r.env.Exec(t, `DELETE FROM ctrlz.policy_outbox`)
	r.run(periodic.JobHorizon)
	if r.count(`SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1 AND aggregate_type = 'endpoint_set'`, a.Tenant) != 1 {
		t.Error("the tenant with a window was not marked")
	}
	if r.count(`SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1`, b.Tenant) != 0 {
		t.Error("the tenant with no window was marked")
	}
}

// Log pruning: the log below the older kept snapshot goes, a blob nobody can need goes with its file after its row, a blob a
// kept snapshot still names stays, and a blob an active node has not applied past stays.
func TestPruneDeletesTheLogBelowTheOlderSnapshotAndTheBlobsNoNodeNeeds(t *testing.T) {
	r := newRig(t)
	for seq := 1; seq <= 250; seq++ {
		r.env.Exec(t, `INSERT INTO ctrlz.config_log (seq, class, entry_hash, payload) VALUES ($1::bigint, 'policy', sha256(convert_to($1::bigint::text, 'UTF8')), '\x00')`, seq)
	}
	for _, seq := range []int{50, 100, 200} {
		r.env.Exec(t, `INSERT INTO ctrlz.config_snapshot (seq, entry_hash, store_ref) VALUES ($1::bigint, sha256(convert_to($1::bigint::text, 'UTF8')), 'ref')`, seq)
	}
	blob := func(name string, gcAfter any) {
		r.env.Exec(t, `INSERT INTO ctrlz.policy_artifacts (hash, kind, size, store_ref, first_seq, gc_after_seq)
			VALUES (sha256(convert_to($1::text, 'UTF8')), 'profile', 1, $1, 1, $2)`, name, gcAfter)
	}
	blob("bound", nil)
	blob("old", 60)    // at or below the older kept snapshot (100), and below both nodes: goes
	blob("fresh", 150) // above the older kept snapshot: a kept snapshot may still name it
	blob("held", 90)   // a node has applied only up to 80
	r.env.Exec(t, `UPDATE ctrlz.nodes SET applied_seq = 250 WHERE id = $1`, seedNode1)
	r.env.Exec(t, `UPDATE ctrlz.nodes SET applied_seq = 80 WHERE id = $1`, seedNode2)

	// The floor is the older of the two latest snapshots (200 and 100), so 100; the snapshot at 50 is an older one the compiler would
	// already have deleted, and it changes nothing here.
	r.run(periodic.JobPrune)

	if got := r.count(`SELECT count(*) FROM ctrlz.config_log WHERE seq < 100`); got != 0 {
		t.Errorf("%d log rows below the floor stayed", got)
	}
	if got := r.count(`SELECT count(*) FROM ctrlz.config_log WHERE seq >= 100`); got != 151 {
		t.Errorf("%d log rows at or above the floor, want 151", got)
	}
	if r.count(`SELECT count(*) FROM ctrlz.policy_artifacts WHERE store_ref = 'old'`) != 0 || len(r.blobs.gone) != 1 {
		t.Errorf("the collectable blob: files deleted %d", len(r.blobs.gone))
	}
	for _, name := range []string{"bound", "fresh", "held"} {
		if r.count(`SELECT count(*) FROM ctrlz.policy_artifacts WHERE store_ref = $1`, name) != 1 {
			t.Errorf("blob %s was collected", name)
		}
	}
}

// J12-r1-3 and 10: a file goes while the compiler's log lock is still held, so a re-bind of the same content can never meet a
// row that is gone and a file that is still there, or the other way round, and a file is never removed after the lock is
// released. The probe asks from a second session whether the lock is free at the moment the file is removed.
func TestPruneRemovesEachBlobFileWhileTheLogLockIsHeld(t *testing.T) {
	r := newRig(t)
	r.env.Exec(t, `INSERT INTO ctrlz.config_snapshot (seq, entry_hash, store_ref) VALUES (100, sha256(convert_to('100', 'UTF8')), 'ref'), (200, sha256(convert_to('200', 'UTF8')), 'ref')`)
	for _, name := range []string{"a", "b", "c"} {
		r.env.Exec(t, `INSERT INTO ctrlz.policy_artifacts (hash, kind, size, store_ref, first_seq, gc_after_seq)
			VALUES (sha256(convert_to($1::text, 'UTF8')), 'profile', 1, $1, 1, 10)`, name)
	}
	r.env.Exec(t, `UPDATE ctrlz.nodes SET applied_seq = 250`)
	r.blobs.probe = func() bool {
		conn, err := r.env.DB.Super(r.env.Ctx)
		if err != nil {
			t.Error(err)
			return false
		}
		defer conn.Close(r.env.Ctx)
		var free bool
		if err := conn.QueryRow(r.env.Ctx, `SELECT pg_try_advisory_lock(hashtextextended('ctrlz.config_log', 0))`).Scan(&free); err != nil {
			t.Error(err)
			return false
		}
		return !free
	}
	r.run(periodic.JobPrune)
	if len(r.blobs.gone) != 3 {
		t.Fatalf("%d files removed, want 3", len(r.blobs.gone))
	}
	for i, held := range r.blobs.locked {
		if !held {
			t.Errorf("file %d was removed after the log lock was released", i)
		}
	}
}

// J12-r2-7: a file that will not go fails the batch, which rolls back: the rows stay collectable and the next pass retries them,
// instead of the row going and the file being an orphan nothing collects.
func TestPruneKeepsTheRowsOfABatchWhoseFileWillNotGo(t *testing.T) {
	r := newRig(t)
	r.env.Exec(t, `INSERT INTO ctrlz.config_snapshot (seq, entry_hash, store_ref) VALUES (100, sha256(convert_to('100', 'UTF8')), 'ref'), (200, sha256(convert_to('200', 'UTF8')), 'ref')`)
	r.env.Exec(t, `INSERT INTO ctrlz.policy_artifacts (hash, kind, size, store_ref, first_seq, gc_after_seq)
		VALUES (sha256(convert_to('a', 'UTF8')), 'profile', 1, 'a', 1, 10)`)
	r.env.Exec(t, `UPDATE ctrlz.nodes SET applied_seq = 250`)
	r.blobs.fail = errors.New("the volume refused")
	if err := r.runner.RunJob(r.env.Ctx, periodic.JobPrune); err == nil {
		t.Fatal("a file that would not go was not reported")
	}
	if r.count(`SELECT count(*) FROM ctrlz.policy_artifacts`) != 1 {
		t.Fatal("the row went although its file did not")
	}
	r.blobs.fail = nil
	r.run(periodic.JobPrune)
	if r.count(`SELECT count(*) FROM ctrlz.policy_artifacts`) != 0 {
		t.Error("the retry did not collect the row")
	}
}

// J12-r1-4: a tenant with more profiles than one batch names, each holding a few expired rules, is purged in one run. The
// drain used to stop after the first 50 profiles whenever they held fewer than a batch of rules.
func TestExpiredRulesPurgeTheProfilesBeyondTheFirstPage(t *testing.T) {
	r := newRig(t)
	// A batch big enough that the rules deleted never reach it: only the page of profiles can say there is more.
	big, err := periodic.New(periodic.Config{Store: r.env.Worker(t), Log: slog.New(slog.NewJSONHandler(io.Discard, nil)), Page: 1, Batch: 1000})
	if err != nil {
		t.Fatal(err)
	}
	r.runner = big
	a := r.env.A
	r.env.Exec(t, `INSERT INTO ctrlz.profiles (tenant_id, id, name) SELECT $1, gen_random_uuid(), 'bulk ' || g FROM generate_series(1, 120) g`, a.Tenant)
	r.env.Exec(t, `INSERT INTO ctrlz.rules (tenant_id, profile_id, rule_key, match_kind, action, expires_at)
		SELECT p.tenant_id, p.id, 'gone.example.test', 'domain', 'block', now() - interval '1 hour' FROM ctrlz.profiles p WHERE p.tenant_id = $1 AND p.name LIKE 'bulk %'`, a.Tenant)
	r.run(periodic.JobRules)
	if got := r.count(`SELECT count(*) FROM ctrlz.rules WHERE tenant_id = $1 AND expires_at <= now()`, a.Tenant); got != 0 {
		t.Errorf("%d expired rules of A stayed after one run", got)
	}
}

// J12-r1-5 and 16: the tenant deletes the host while the pass resolves it. The write must skip the host and the pass must end
// without an error (the row would have failed the whole Endpoint at commit, on the deferred foreign key).
func TestDDNSSkipsAHostTheTenantDeletedWhileItWasResolved(t *testing.T) {
	r := newRig(t)
	a := r.env.A
	r.env.Exec(t, `UPDATE ctrlz.endpoints SET authorize_ddns = true WHERE tenant_id = $1`, a.Tenant)
	r.env.Exec(t, `INSERT INTO ctrlz.endpoint_ddns_hosts (tenant_id, endpoint_id, hostname) VALUES ($1, $2, 'second.example.test')`, a.Tenant, a.Endpoint)
	r.res.by["home1.example.test"] = addrs("8.8.8.8")
	r.res.by["second.example.test"] = addrs("1.1.1.1")
	r.res.onLookup = func(host string) {
		if host == "home1.example.test" {
			// As the route does since 0075: the host goes with the addresses it wrote (the foreign key is deferred and no longer cascades).
			r.env.Exec(t, `WITH gone AS (DELETE FROM ctrlz.authorized_ips WHERE tenant_id = $1 AND ddns_host_id IN
				(SELECT id FROM ctrlz.endpoint_ddns_hosts WHERE tenant_id = $1 AND hostname = 'home1.example.test'))
				DELETE FROM ctrlz.endpoint_ddns_hosts WHERE tenant_id = $1 AND hostname = 'home1.example.test'`, a.Tenant)
		}
	}
	r.run(periodic.JobDDNS)
	if r.count(`SELECT count(*) FROM ctrlz.authorized_ips WHERE tenant_id = $1 AND source = 'ddns' AND cidr = '1.1.1.1/32'`, a.Tenant) != 1 {
		t.Error("the other host of the Endpoint was not updated")
	}
	if r.count(`SELECT count(*) FROM ctrlz.authorized_ips WHERE tenant_id = $1 AND cidr = '8.8.8.8/32'`, a.Tenant) != 0 {
		t.Error("an address was written for the deleted host")
	}
}

// J12-r1-12: hosts that all raise the same alert leave one open alert for the tenant, and another tenant's alert is its own.
func TestDDNSRaisesOneAlertPerReasonAndTenant(t *testing.T) {
	r := newRig(t)
	a, b := r.env.A, r.env.B
	r.env.Exec(t, `UPDATE ctrlz.endpoints SET authorize_ddns = true`)
	for _, h := range []string{"x1", "x2", "x3"} {
		r.env.Exec(t, `INSERT INTO ctrlz.endpoint_ddns_hosts (tenant_id, endpoint_id, hostname) VALUES ($1, $2, $3)`, a.Tenant, a.Endpoint, h+".example.test")
		r.res.by[h+".example.test"] = addrs("10.10.34.5")
	}
	r.res.by["home1.example.test"] = addrs("10.10.34.5")
	r.res.by["home2.example.test"] = addrs("10.10.34.5")
	r.run(periodic.JobDDNS)
	if got := r.count(`SELECT count(*) FROM ctrlz.alerts WHERE kind = 'periodic' AND params ->> 'reason' = 'ddns_injected' AND params ->> 'tenant_id' = $1`, a.Tenant.String()); got != 1 {
		t.Errorf("%d open alerts for tenant A, want 1", got)
	}
	if got := r.count(`SELECT count(*) FROM ctrlz.alerts WHERE kind = 'periodic' AND params ->> 'reason' = 'ddns_injected' AND params ->> 'tenant_id' = $1`, b.Tenant.String()); got != 1 {
		t.Errorf("%d open alerts for tenant B, want 1", got)
	}
}

// D82 (P3 4.6): a DDNS host feeds Authorized IPs only and makes no Plain DNS claim, whatever the Endpoint holds or the claim budget says;
// the owner presses the claim link from the router instead.
func TestDDNSMakesNoPlainDNSClaim(t *testing.T) {
	r := newRig(t)
	a := r.env.A
	// The seed holds a claim of each tenant, so the run is judged by what it adds.
	claims := func() int { return r.count(`SELECT count(*) FROM ctrlz.ip_claims WHERE tenant_id = $1`, a.Tenant) }
	before := claims()
	r.env.Exec(t, `UPDATE ctrlz.endpoints SET authorize_ddns = true, legacy_dns = true WHERE tenant_id = $1`, a.Tenant)
	r.res.by["home1.example.test"] = addrs("8.8.8.8")
	r.run(periodic.JobDDNS)
	if r.count(`SELECT count(*) FROM ctrlz.authorized_ips WHERE tenant_id = $1 AND source = 'ddns' AND cidr = '8.8.8.8/32'`, a.Tenant) != 1 {
		t.Error("the host wrote no Authorized IP")
	}
	if claims() != before {
		t.Error("a DDNS host made a Plain DNS claim")
	}
}

// J12-r3-5: a pass whose time ends inside a tenant does not move past it: the next pass begins with that tenant.
func TestDDNSPassThatEndsInsideATenantResumesAtThatTenant(t *testing.T) {
	r := newRig(t)
	a, b := r.env.A, r.env.B
	r.env.Exec(t, `UPDATE ctrlz.endpoints SET authorize_ddns = true`)
	r.res.by["home1.example.test"] = addrs("8.8.8.8")
	r.res.by["home2.example.test"] = addrs("9.9.9.9")
	// The tenants are walked in id order; the pass is cut while it resolves the second one's host.
	second, secondHost, secondAddr := b.Tenant, "home2.example.test", "9.9.9.9/32"
	if b.Tenant.String() < a.Tenant.String() {
		second, secondHost, secondAddr = a.Tenant, "home1.example.test", "8.8.8.8/32"
	}
	ctx, cancel := context.WithCancel(r.env.Ctx)
	defer cancel()
	r.res.onLookup = func(host string) {
		if host == secondHost {
			cancel()
		}
	}
	if err := r.runner.RunJob(ctx, periodic.JobDDNS); err != nil {
		t.Fatalf("a pass that ran out of time failed: %v", err)
	}
	r.res.onLookup = nil
	r.run(periodic.JobDDNS)
	if r.count(`SELECT count(*) FROM ctrlz.authorized_ips WHERE tenant_id = $1 AND source = 'ddns' AND cidr = $2`, second, secondAddr) != 1 {
		t.Error("the tenant the first pass was cut in was skipped for a round")
	}
}

// J12-r3-2: a file that will not go keeps its own row only; the rows after it in hash order are collected, and the pass says
// it failed.
func TestPruneGoesPastAFileThatWillNotGo(t *testing.T) {
	r := newRig(t)
	r.env.Exec(t, `INSERT INTO ctrlz.config_snapshot (seq, entry_hash, store_ref) VALUES (100, sha256(convert_to('100', 'UTF8')), 'ref'), (200, sha256(convert_to('200', 'UTF8')), 'ref')`)
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		r.env.Exec(t, `INSERT INTO ctrlz.policy_artifacts (hash, kind, size, store_ref, first_seq, gc_after_seq)
			VALUES (sha256(convert_to($1::text, 'UTF8')), 'profile', 1, $1, 1, 10)`, name)
	}
	r.env.Exec(t, `UPDATE ctrlz.nodes SET applied_seq = 250`)
	stuck := sha256.Sum256([]byte("a"))
	r.blobs.failFor = func(h []byte) bool { return bytes.Equal(h, stuck[:]) }
	if err := r.runner.RunJob(r.env.Ctx, periodic.JobPrune); err == nil {
		t.Fatal("a file that would not go was not reported")
	}
	if r.count(`SELECT count(*) FROM ctrlz.policy_artifacts`) != 1 ||
		r.count(`SELECT count(*) FROM ctrlz.policy_artifacts WHERE hash = $1`, stuck[:]) != 1 {
		t.Fatal("the rows other than the stuck one were not collected, or the stuck one went")
	}
}

// A node the log is pruned for is an active one: a pending node has no log to follow yet (it starts from GetSnapshot), and a
// revoked one is gone. Both sit at applied_seq 0 here, far below the blob's gc_after_seq, and neither may hold it back
// (T-083, spec 11.5). Removing the status = 'active' filter of ActiveApplied makes the minimum 0 and the blob stays.
func TestPruneIsNotHeldBackByAPendingOrARevokedNode(t *testing.T) {
	r := newRig(t)
	r.env.Exec(t, `INSERT INTO ctrlz.config_snapshot (seq, entry_hash, store_ref) VALUES (100, sha256(convert_to('100', 'UTF8')), 'ref'), (200, sha256(convert_to('200', 'UTF8')), 'ref')`)
	r.env.Exec(t, `INSERT INTO ctrlz.policy_artifacts (hash, kind, size, store_ref, first_seq, gc_after_seq)
		VALUES (sha256(convert_to('old', 'UTF8')), 'profile', 1, 'old', 1, 60)`)
	r.env.Exec(t, `UPDATE ctrlz.nodes SET applied_seq = 250`)
	r.env.Exec(t, `INSERT INTO ctrlz.nodes (id, slot, name, status, dns_advertised_ip, applied_seq) VALUES
		(gen_random_uuid(), 3, 'node-pending', 'pending', '192.0.2.3', 0),
		(gen_random_uuid(), 4, 'node-revoked', 'revoked', '192.0.2.4', 0)`)

	r.run(periodic.JobPrune)

	if r.count(`SELECT count(*) FROM ctrlz.policy_artifacts WHERE store_ref = 'old'`) != 0 || len(r.blobs.gone) != 1 {
		t.Errorf("a pending or revoked node held the collection back (files removed: %d)", len(r.blobs.gone))
	}
}

// The alert of an active node that holds the collection back for a day (blob_gc_held, spec 8): not before the day, once after
// it, for that node only, and never for a pending or a revoked node at applied_seq 0. Dropping the day test fails the 23 hour
// check; dropping the status filter makes the count three.
func TestPruneAlertsOnlyForAnActiveNodeThatHeldTheBlobsForADay(t *testing.T) {
	r := newRig(t)
	now := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	runner, err := periodic.New(periodic.Config{
		Store: r.env.Worker(t), Log: slog.New(slog.NewJSONHandler(io.Discard, nil)), Blobs: r.blobs, Page: 1, Batch: 2,
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	prune := func() {
		t.Helper()
		if err := runner.RunJob(r.env.Ctx, periodic.JobPrune); err != nil {
			t.Fatal(err)
		}
	}
	held := func() int {
		return r.count(`SELECT count(*) FROM ctrlz.alerts WHERE kind = 'periodic' AND params ->> 'reason' = 'blob_gc_held'`)
	}

	r.env.Exec(t, `INSERT INTO ctrlz.config_snapshot (seq, entry_hash, store_ref) VALUES (100, sha256(convert_to('100', 'UTF8')), 'ref'), (200, sha256(convert_to('200', 'UTF8')), 'ref')`)
	r.env.Exec(t, `INSERT INTO ctrlz.policy_artifacts (hash, kind, size, store_ref, first_seq, gc_after_seq)
		VALUES (sha256(convert_to('held', 'UTF8')), 'profile', 1, 'held', 1, 90)`)
	r.env.Exec(t, `UPDATE ctrlz.nodes SET applied_seq = 250 WHERE id = $1`, seedNode1)
	r.env.Exec(t, `UPDATE ctrlz.nodes SET applied_seq = 80 WHERE id = $1`, seedNode2)
	r.env.Exec(t, `INSERT INTO ctrlz.nodes (id, slot, name, status, dns_advertised_ip, applied_seq) VALUES
		(gen_random_uuid(), 3, 'node-pending', 'pending', '192.0.2.3', 0),
		(gen_random_uuid(), 4, 'node-revoked', 'revoked', '192.0.2.4', 0)`)

	prune() // first sight of the holder: remembered, no alert
	now = now.Add(23 * time.Hour)
	prune()
	if held() != 0 {
		t.Fatal("the alert came before the node held the blobs for a day")
	}
	now = now.Add(2 * time.Hour)
	prune()
	if held() != 1 || r.count(`SELECT count(*) FROM ctrlz.alerts WHERE kind = 'periodic' AND params ->> 'reason' = 'blob_gc_held' AND params ->> 'node_id' = $1`, seedNode2) != 1 {
		t.Fatalf("after a day: %d alerts, want exactly one, for the active node that is behind", held())
	}
	if r.count(`SELECT count(*) FROM ctrlz.policy_artifacts WHERE store_ref = 'held'`) != 1 {
		t.Error("the blob the node still needs was collected")
	}

	// The node catches up: the blob goes and the day starts over for anyone who falls behind again.
	r.env.Exec(t, `UPDATE ctrlz.nodes SET applied_seq = 250 WHERE id = $1`, seedNode2)
	prune()
	if r.count(`SELECT count(*) FROM ctrlz.policy_artifacts WHERE store_ref = 'held'`) != 0 {
		t.Error("the blob stayed after the last active node applied past it")
	}
}

// T-091: an answer in the carrier-grade NAT range (100.64.0.0/10) is no public address of the tenant's router. It writes no
// authorized row and no claim, is recorded as a lookup with no public address, and the edges of the range are told apart from
// the public space around it (100.63.255.255 and 100.128.0.1 are public). The other tenant's host is unaffected.
func TestDDNSWritesNothingForACGNATAnswer(t *testing.T) {
	r := newRig(t)
	a, b := r.env.A, r.env.B
	r.env.Exec(t, `UPDATE ctrlz.endpoints SET authorize_ddns = true`)
	r.res.by["home1.example.test"] = addrs("100.64.0.1", "100.127.255.255")
	r.res.by["home2.example.test"] = addrs("9.9.9.9")

	r.run(periodic.JobDDNS)

	if r.count(`SELECT count(*) FROM ctrlz.authorized_ips WHERE tenant_id = $1 AND source = 'ddns' AND cidr <<= '100.64.0.0/10'`, a.Tenant) != 0 ||
		r.count(`SELECT count(*) FROM ctrlz.ip_claims WHERE tenant_id = $1 AND source = 'ddns' AND cidr <<= '100.64.0.0/10'`, a.Tenant) != 0 {
		t.Fatal("a CGNAT answer wrote a row")
	}
	if r.count(`SELECT count(*) FROM ctrlz.endpoint_ddns_hosts WHERE tenant_id = $1 AND last_error = 'no_public'`, a.Tenant) != 1 {
		t.Error("the CGNAT answer was not recorded as a lookup with no public address")
	}
	if r.count(`SELECT count(*) FROM ctrlz.authorized_ips WHERE tenant_id = $1 AND source = 'ddns' AND cidr = '9.9.9.9/32'`, b.Tenant) != 1 {
		t.Error("the other tenant's public answer was not written")
	}

	// The addresses just outside the range are public.
	r.res.by["home1.example.test"] = addrs("100.63.255.255", "100.128.0.1")
	r.run(periodic.JobDDNS)
	if r.count(`SELECT count(*) FROM ctrlz.authorized_ips WHERE tenant_id = $1 AND source = 'ddns' AND cidr IN ('100.63.255.255/32', '100.128.0.1/32')`, a.Tenant) != 2 {
		t.Error("an address next to the CGNAT range was refused")
	}
}

// The sweep of P4b 11: an unblock request older than 90 days goes whatever its state, a logo older than a day that no block page
// names goes, and a tenant's sweep never touches the other's rows.
func TestBlockSweepDeletesOldRequestsAndUnnamedLogosOfEachTenantOnly(t *testing.T) {
	r := newRig(t)
	a, b := r.env.A, r.env.B
	req := func(tn, profile, ep any, name, age string) {
		r.env.Exec(t, `INSERT INTO ctrlz.unblock_requests (tenant_id, profile_id, endpoint_id, qname, created_at) VALUES ($1, $2, $3, $4, now() - $5::interval)`, tn, profile, ep, name, age)
	}
	req(a.Tenant, a.Profile, a.Endpoint, "old.example", "100 days")
	req(a.Tenant, a.Profile, a.Endpoint, "new.example", "10 days")
	req(b.Tenant, b.Profile, b.Endpoint, "oldb.example", "100 days")
	req(b.Tenant, b.Profile, b.Endpoint, "newb.example", "1 day")
	logo := func(tn any, name, age string) {
		r.env.Exec(t, `INSERT INTO ctrlz.tenant_assets (tenant_id, kind, sha256, mime, size, bytes, created_at)
			VALUES ($1, 'logo', sha256(convert_to($2::text, 'UTF8')), 'image/png', 1, '\x00', now() - $3::interval)`, tn, name, age)
	}
	logo(a.Tenant, "a-named", "3 days")
	logo(a.Tenant, "a-unnamed", "3 days")
	logo(a.Tenant, "a-fresh", "1 hour")
	logo(b.Tenant, "b-unnamed", "3 days")
	// The seed gives Profile its own block page, so the page that names the logo is the second profile's.
	r.env.Exec(t, `INSERT INTO ctrlz.block_pages (tenant_id, profile_id, logo_asset_id)
		SELECT tenant_id, $2::uuid, id FROM ctrlz.tenant_assets WHERE tenant_id = $1 AND sha256 = sha256(convert_to('a-named', 'UTF8'))`, a.Tenant, a.Profile2)

	r.run(periodic.JobBlockSweep)

	asset := func(name string) int {
		return r.count(`SELECT count(*) FROM ctrlz.tenant_assets WHERE sha256 = sha256(convert_to($1::text, 'UTF8'))`, name)
	}
	if r.count(`SELECT count(*) FROM ctrlz.unblock_requests WHERE qname IN ('old.example', 'oldb.example')`) != 0 {
		t.Error("a request older than 90 days stayed")
	}
	if r.count(`SELECT count(*) FROM ctrlz.unblock_requests WHERE qname IN ('new.example', 'newb.example')`) != 2 {
		t.Error("a newer request went")
	}
	if asset("a-named") != 1 || asset("a-fresh") != 1 {
		t.Error("a logo that a page names, or one made an hour ago, went")
	}
	if asset("a-unnamed") != 0 || asset("b-unnamed") != 0 {
		t.Error("an old logo that no page names stayed")
	}
}

// B7-r4-1: a page save that commits its reference to a logo after the sweep took its snapshot must keep the logo. The page insert holds
// a key share on the logo row, so the sweep's DELETE waits for it; with ON DELETE SET NULL it then went ahead and cleared the new
// page's logo_asset_id without an error. With NO ACTION (0109) the foreign key check fails the batch, the reference wins and the job
// does not fail.
func TestBlockSweepDoesNotClearALogoThatAPageSaveJustNamed(t *testing.T) {
	r := newRig(t)
	a := r.env.A
	r.env.Exec(t, `INSERT INTO ctrlz.tenant_assets (tenant_id, kind, sha256, mime, size, bytes, created_at)
		VALUES ($1, 'logo', sha256(convert_to('raced', 'UTF8')), 'image/png', 1, '\x00', now() - interval '3 days')`, a.Tenant)

	save, err := r.env.DB.Super(r.env.Ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer save.Close(r.env.Ctx)
	tx, err := save.Begin(r.env.Ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(r.env.Ctx, `INSERT INTO ctrlz.block_pages (tenant_id, profile_id, logo_asset_id)
		SELECT tenant_id, $2::uuid, id FROM ctrlz.tenant_assets WHERE tenant_id = $1 AND sha256 = sha256(convert_to('raced', 'UTF8'))`, a.Tenant, a.Profile2); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() { done <- r.runner.RunJob(r.env.Ctx, periodic.JobBlockSweep) }()
	// The sweep's snapshot cannot see the uncommitted page, so its DELETE reaches the logo row and waits on the page's key share.
	for i := 0; ; i++ {
		if r.count(`SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND datname = current_database()`) > 0 {
			break
		}
		if i > 200 {
			t.Fatal("the sweep never waited for the page save")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := tx.Commit(r.env.Ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("a lost race failed the job: %v", err)
	}
	if r.count(`SELECT count(*) FROM ctrlz.tenant_assets WHERE sha256 = sha256(convert_to('raced', 'UTF8'))`) != 1 {
		t.Error("the logo that the page names was deleted")
	}
	if r.count(`SELECT count(*) FROM ctrlz.block_pages WHERE tenant_id = $1 AND profile_id = $2 AND logo_asset_id IS NOT NULL`, a.Tenant, a.Profile2) != 1 {
		t.Error("the page lost its logo")
	}
}

// The sweep of p7-admin-ops 8.2: an answered or closed feedback item goes a year after its last change, a new or read one never goes, and a
// tenant's sweep never touches the other's rows.
func TestFeedbackSweepDeletesOnlyOldAnsweredItemsOfEachTenant(t *testing.T) {
	r := newRig(t)
	a, b := r.env.A, r.env.B
	r.env.Exec(t, `DELETE FROM ctrlz.feedback_items`)
	item := func(tn any, body, status, age string) {
		r.env.Exec(t, `INSERT INTO ctrlz.feedback_items (tenant_id, kind, body, status, created_at, updated_at)
			VALUES ($1, 'contact', $2, $3, now() - $4::interval, now() - $4::interval)`, tn, body, status, age)
	}
	item(a.Tenant, "a-replied-old", "replied", "400 days")
	item(a.Tenant, "a-closed-old", "closed", "400 days")
	item(a.Tenant, "a-new-old", "new", "400 days")
	item(a.Tenant, "a-read-old", "read", "400 days")
	item(a.Tenant, "a-replied-recent", "replied", "300 days")
	item(b.Tenant, "b-closed-old", "closed", "366 days")
	item(b.Tenant, "b-closed-recent", "closed", "364 days")

	r.run(periodic.JobFeedback)

	left := func(body string) int {
		return r.count(`SELECT count(*) FROM ctrlz.feedback_items WHERE body = $1`, body)
	}
	for _, gone := range []string{"a-replied-old", "a-closed-old", "b-closed-old"} {
		if left(gone) != 0 {
			t.Errorf("%s stayed", gone)
		}
	}
	for _, kept := range []string{"a-new-old", "a-read-old", "a-replied-recent", "b-closed-recent"} {
		if left(kept) != 1 {
			t.Errorf("%s went", kept)
		}
	}
}

// One tenant's transaction must delete that tenant's rows only. The worker's policies on feedback_items are permissive (it may read every row
// and delete every answered one), and Postgres ORs them with tenant_isolation, so only the tenant predicate of the statement keeps tenant A's
// sweep off tenant B's rows (P7B5-r1-4). The whole job cannot show it: it visits both tenants and ends with both swept.
func TestFeedbackSweepOfOneTenantLeavesTheOtherTenantsRows(t *testing.T) {
	r := newRig(t)
	a, b := r.env.A, r.env.B
	r.env.Exec(t, `DELETE FROM ctrlz.feedback_items`)
	for _, tn := range []any{a.Tenant, b.Tenant} {
		r.env.Exec(t, `INSERT INTO ctrlz.feedback_items (tenant_id, kind, body, status, created_at, updated_at)
			VALUES ($1, 'contact', 'old answered', 'replied', now() - interval '500 days', now() - interval '500 days')`, tn)
	}
	var swept int
	err := r.env.Worker(t).WithTenant(r.env.Ctx, a.Tenant, store.TxOpts{}, func(tx store.Tx) (err error) {
		swept, err = tx.FeedbackSweep(time.Now().Add(-periodic.FeedbackKeep), 100)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if swept != 1 {
		t.Fatalf("tenant A's sweep deleted %d rows, want 1", swept)
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.feedback_items WHERE tenant_id = $1`, a.Tenant); n != 0 {
		t.Errorf("tenant A kept %d answered rows", n)
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.feedback_items WHERE tenant_id = $1`, b.Tenant); n != 1 {
		t.Errorf("tenant A's sweep left tenant B %d rows, want 1", n)
	}
}

// The sweep of p7-admin-ops 5.5 and 12: an erasure ended 400 days ago (done or undone) goes, a younger one and an open one stay however old
// it is, because the open one is what the overdue alert is about.
func TestErasureSweepDeletesOnlyEndedErasuresOlderThan400Days(t *testing.T) {
	r := newRig(t)
	r.env.Exec(t, `DELETE FROM ctrlz.account_erasures`)
	row := func(requested, done, undone string) {
		r.env.Exec(t, `INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics, requested_at, done_at, undone_at)
			VALUES (uuidv7(), 'user', true, now() - $1::interval, now() - NULLIF($2, '')::interval, now() - NULLIF($3, '')::interval)`, requested, done, undone)
	}
	row("500 days", "401 days", "") // done long ago: goes
	row("500 days", "", "401 days") // undone long ago: goes
	row("500 days", "399 days", "") // done a little under 400 days ago: stays
	row("450 days", "", "")         // open and far past 40 days: stays, the alert is about it
	row("500 days", "", "100 days") // undone recently: stays
	r.run(periodic.JobErasures)
	if n := r.count(`SELECT count(*) FROM ctrlz.account_erasures`); n != 3 {
		t.Fatalf("%d erasures are left, want 3", n)
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.account_erasures WHERE done_at IS NULL AND undone_at IS NULL`); n != 1 {
		t.Errorf("the open erasure was swept: %d open left", n)
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.account_erasures WHERE done_at < now() - interval '400 days' OR undone_at < now() - interval '400 days'`); n != 0 {
		t.Errorf("%d erasures older than 400 days stayed", n)
	}
}

// The sweep of p7-admin-ops 12: a host-run record older than 400 days goes, except the newest row of its kind and the newest ok row of its kind,
// which the alerts and the page measure from. Younger rows stay.
func TestOpsRunsSweepKeepsTheNewestAndTheNewestGoodOfEachKind(t *testing.T) {
	r := newRig(t)
	r.env.Exec(t, `DELETE FROM ctrlz.ops_runs`)
	row := func(kind, state, age string) {
		r.env.Exec(t, `INSERT INTO ctrlz.ops_runs (kind, state, started_at, finished_at) VALUES ($1, $2, now() - $3::interval, now() - $3::interval)`, kind, state, age)
	}
	// base: three old rows, the newest of them failed. The newest ok one (500 days) and the newest (450 days) stay, the 600 days one goes.
	row("base", "ok", "600 days")
	row("base", "ok", "500 days")
	row("base", "failed", "450 days")
	// rehearsal: one old row only, which is both the newest and the newest ok: it stays.
	row("rehearsal", "ok", "700 days")
	// secrets: a recent row and an old one: the old one is neither, so it goes.
	row("secrets", "ok", "10 days")
	row("secrets", "ok", "401 days")
	// upgrade: an old failed row with no ok one: it is the newest, so it stays.
	row("upgrade", "failed", "800 days")
	r.run(periodic.JobOpsRuns)
	if n := r.count(`SELECT count(*) FROM ctrlz.ops_runs`); n != 5 {
		t.Fatalf("%d rows are left, want 5", n)
	}
	for _, c := range []struct {
		q    string
		want int
	}{
		{`SELECT count(*) FROM ctrlz.ops_runs WHERE kind = 'base' AND started_at < now() - interval '550 days'`, 0},
		{`SELECT count(*) FROM ctrlz.ops_runs WHERE kind = 'base'`, 2},
		{`SELECT count(*) FROM ctrlz.ops_runs WHERE kind = 'rehearsal'`, 1},
		{`SELECT count(*) FROM ctrlz.ops_runs WHERE kind = 'secrets' AND started_at < now() - interval '400 days'`, 0},
		{`SELECT count(*) FROM ctrlz.ops_runs WHERE kind = 'upgrade'`, 1},
	} {
		if n := r.count(c.q); n != c.want {
			t.Errorf("%s: %d, want %d", c.q, n, c.want)
		}
	}
}

// T-402-endpoints-2: two names of one Endpoint resolve to one address and the row is the first name's. When that name moves away
// while the other still resolves to the address, the address stays and becomes the other's; when the other stops naming it too, it
// goes. B's host answers with the same address throughout and keeps its own row only.
// A second name whose last lookup failed may be a dead one (S41-1-2): the address is not handed to it, even with an answer an hour
// old and even when it fails in the same pass that the first name moves, or it could never leave.
// Mutations: `o.last_error IS NULL` dropped from qDDNSHandOver, or the failed hosts no longer processed first (the two cases with a
// failing second name fail); DDNSHandOver not called by the pass (the address leaves with the first name); its `o.endpoint_id`/tenant
// predicate dropped (A's row would pass to B's host); `NOT (cidr = ANY keep)` dropped (ownership churns every pass, and the last step fails).
// The age limit is held by the host delete's test in internal/endpoints.
func TestDDNSKeepsAnAddressAnotherHostOfTheEndpointStillResolvesTo(t *testing.T) {
	r := newRig(t)
	a, b := r.env.A, r.env.B
	r.env.Exec(t, `UPDATE ctrlz.endpoints SET authorize_ddns = true`)
	r.env.Exec(t, `INSERT INTO ctrlz.endpoint_ddns_hosts (tenant_id, endpoint_id, hostname) VALUES ($1, $2, 'second1.example.test')`, a.Tenant, a.Endpoint)
	r.res.by["home1.example.test"] = addrs("8.8.8.8")
	r.res.by["second1.example.test"] = addrs("8.8.8.8")
	r.res.by["home2.example.test"] = addrs("8.8.8.8")
	r.run(periodic.JobDDNS)

	owned := func(tenant any, host, addr string) int {
		return r.count(`SELECT count(*) FROM ctrlz.authorized_ips i JOIN ctrlz.endpoint_ddns_hosts h ON h.tenant_id = i.tenant_id AND h.id = i.ddns_host_id
			WHERE i.tenant_id = $1 AND h.hostname = $2 AND i.cidr = $3::text::cidr`, tenant, host, addr)
	}
	if owned(a.Tenant, "home1.example.test", "8.8.8.8/32") != 1 {
		t.Fatal("the row is not the first host's, so the case below would prove nothing")
	}

	// The first name moves and the second still answers with the address.
	r.res.by["home1.example.test"] = addrs("1.1.1.1")
	r.run(periodic.JobDDNS)
	if owned(a.Tenant, "second1.example.test", "8.8.8.8/32") != 1 {
		t.Fatal("an address the other host still resolves to was removed or did not become its own")
	}
	if owned(b.Tenant, "home2.example.test", "8.8.8.8/32") != 1 {
		t.Error("B's row moved")
	}

	// The second name moves too: nobody names the address any more.
	r.res.by["second1.example.test"] = addrs("1.1.1.1")
	r.run(periodic.JobDDNS)
	if r.count(`SELECT count(*) FROM ctrlz.authorized_ips WHERE tenant_id = $1 AND cidr = '8.8.8.8/32'`, a.Tenant) != 0 {
		t.Error("an address no host of the Endpoint resolves to stayed")
	}

	// Both names answer with a new address and the first takes the row; then the first moves while the second is failing: first in
	// the same pass, then with the failure already on record beside an answer an hour old.
	left := func() int {
		return r.count(`SELECT count(*) FROM ctrlz.authorized_ips WHERE tenant_id = $1 AND cidr = '9.9.9.9/32'`, a.Tenant)
	}
	for _, known := range []bool{false, true} {
		r.res.fail["second1.example.test"] = false
		r.res.by["home1.example.test"] = addrs("9.9.9.9")
		r.res.by["second1.example.test"] = addrs("9.9.9.9")
		r.run(periodic.JobDDNS)
		if left() != 1 || owned(a.Tenant, "home1.example.test", "9.9.9.9/32") != 1 {
			t.Fatal("the new address is not the first host's, so the case below would prove nothing")
		}
		r.res.fail["second1.example.test"] = true
		if known {
			r.env.Exec(t, `UPDATE ctrlz.endpoint_ddns_hosts SET last_resolved_at = now() - interval '1 hour', last_error = 'lookup_failed' WHERE tenant_id = $1 AND hostname = 'second1.example.test'`, a.Tenant)
		}
		r.res.by["home1.example.test"] = addrs("1.1.1.1")
		r.run(periodic.JobDDNS)
		if left() != 0 {
			t.Errorf("failure already recorded %v: the address was handed to a name whose lookup failed", known)
		}
	}
	// The second name answers again and still holds the address: it learns it again.
	r.res.fail["second1.example.test"] = false
	r.run(periodic.JobDDNS)
	if owned(a.Tenant, "second1.example.test", "9.9.9.9/32") != 1 {
		t.Error("a name that failed once did not learn its address again")
	}
	if owned(b.Tenant, "home2.example.test", "8.8.8.8/32") != 1 {
		t.Error("B's row moved")
	}
}

// A run that a clock running ahead recorded is not the newest good run of its kind: the backup watch would otherwise read every later
// silence as on time until that date (p7-admin-ops 9.13 item 30). The rows are the panel's own, of no tenant.
// Mutation: max(finished_at) over every ok row.
func TestTheLastGoodRunOfAKindIsNotOneDatedAhead(t *testing.T) {
	r := newRig(t)
	r.env.Exec(t, `DELETE FROM ctrlz.ops_runs`)
	row := func(kind, at string) {
		r.env.Exec(t, `INSERT INTO ctrlz.ops_runs (kind, state, started_at, finished_at) VALUES ($1, 'ok', now() + $2::interval, now() + $2::interval)`, kind, at)
	}
	row("base", "-30 hours")
	row("base", "60 days")
	row("clickhouse", "60 days")
	var got []store.OpsGood
	err := r.env.Worker(t).WithGlobal(r.env.Ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) {
		got, err = g.OpsLastGood()
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Kind != "base" || time.Since(got[0].FinishedAt) < 29*time.Hour {
		t.Fatalf("the last good runs: %+v", got)
	}
}
