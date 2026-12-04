package dbtest

import (
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Shared/identity"

	"github.com/Kup1ng/CtrlZ-Panel/internal/worker/periodic"
)

// The daily cleanup (docs/specs/p5-analytics.md 7.5, T-261, T-265, T-266) over a real database, as ctrlz_worker. Tenant A turns
// the setting on at 30 days and B does not, with the same old rows, so every case is also the two-tenant case: what A's run
// removes, B's rows stay as they were.

// coverEvery fills the hub's coverage with every hour of the last 40 days, 12 checks each, and clears what the seed left.
func (r *rig) coverEvery() {
	r.t.Helper()
	r.env.Exec(r.t, `DELETE FROM ctrlz.activity_coverage`)
	r.env.Exec(r.t, `INSERT INTO ctrlz.activity_coverage (hour, checks)
		SELECT h, 12 FROM generate_series(date_trunc('hour', now()) - interval '40 days', date_trunc('hour', now()), interval '1 hour') AS h`)
}

// clean removes the seed's clients and addresses of both tenants and turns the cleanup on for A at 30 days (clients) and
// 30 days (addresses); B is off.
func (r *rig) clean(clientDays, ipDays any) {
	r.t.Helper()
	r.env.Exec(r.t, `DELETE FROM ctrlz.clients`)
	r.env.Exec(r.t, `DELETE FROM ctrlz.authorized_ips`)
	r.env.Exec(r.t, `DELETE FROM ctrlz.ip_claims`)
	r.env.Exec(r.t, `DELETE FROM ctrlz.policy_outbox`)
	r.env.Exec(r.t, `UPDATE ctrlz.tenants SET client_cleanup_days = $2, ip_cleanup_days = $3 WHERE id = $1`, r.env.A.Tenant, clientDays, ipDays)
	r.env.Exec(r.t, `UPDATE ctrlz.tenants SET client_cleanup_days = NULL, ip_cleanup_days = NULL WHERE id = $1`, r.env.B.Tenant)
}

func (r *rig) addClient(tenant, endpoint any, label, extra string, daysAgo int) {
	r.t.Helper()
	r.env.Exec(r.t, `INSERT INTO ctrlz.clients (tenant_id, endpoint_id, label, last_seen_at) VALUES ($1, $2, $3, now() - make_interval(days => $4))`,
		tenant, endpoint, label, daysAgo)
	if extra != "" {
		r.env.Exec(r.t, `UPDATE ctrlz.clients SET `+extra+` WHERE tenant_id = $1 AND label = $2`, tenant, label)
	}
}

func (r *rig) hasClient(tenant any, label string) bool {
	r.t.Helper()
	return r.count(`SELECT count(*) FROM ctrlz.clients WHERE tenant_id = $1 AND label = $2`, tenant, label) == 1
}

func TestCleanupRemovesIdleAutoClientsAndKeepsTheRest(t *testing.T) {
	r := newRig(t)
	a, b := r.env.A, r.env.B
	r.coverEvery()
	r.clean(30, nil)
	for _, tn := range []struct{ tenant, ep any }{{a.Tenant, a.Endpoint}, {b.Tenant, b.Endpoint}} {
		r.addClient(tn.tenant, tn.ep, "idle", "", 40)
		r.addClient(tn.tenant, tn.ep, "recent", "", 1)
		r.addClient(tn.tenant, tn.ep, "named", "alias = 'Kitchen'", 40)
		r.addClient(tn.tenant, tn.ep, "grouped", "group_name = 'home'", 40)
		r.addClient(tn.tenant, tn.ep, "leveled", "analytics_level = 'full'", 40)
		r.addClient(tn.tenant, tn.ep, "custom", "is_custom = true", 40)
		r.addClient(tn.tenant, tn.ep, "manual", "source = 'manual'", 40)
		r.addClient(tn.tenant, tn.ep, "default", "", 40)
		r.env.Exec(t, `UPDATE ctrlz.clients SET profile_id = $2 WHERE tenant_id = $1 AND label = 'default'`, tn.tenant, map[bool]any{true: a.Profile, false: b.Profile}[tn.tenant == a.Tenant])
	}
	r.addClient(a.Tenant, a.Endpoint, "withprofile", "profile_id = (SELECT id FROM ctrlz.profiles WHERE tenant_id = clients.tenant_id LIMIT 1)", 40)

	r.run(periodic.JobCleanup)

	if r.hasClient(a.Tenant, "idle") {
		t.Error("an idle auto client stayed")
	}
	for _, kept := range []string{"recent", "named", "grouped", "leveled", "custom", "manual", "default", "withprofile"} {
		if !r.hasClient(a.Tenant, kept) {
			t.Errorf("the client %q went", kept)
		}
	}
	for _, label := range []string{"idle", "recent", "named", "grouped", "leveled", "custom", "manual", "default"} {
		if !r.hasClient(b.Tenant, label) {
			t.Errorf("tenant B's client %q went with the setting off", label)
		}
	}
	if r.count(`SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1 AND aggregate_type = 'endpoint_set'`, a.Tenant) == 0 {
		t.Error("the removal did not mark the Endpoint record")
	}
	if r.count(`SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1`, b.Tenant) != 0 {
		t.Error("B's record was marked")
	}
	if r.count(`SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'cleanup_done' AND (params->>'clients')::int = 1 AND (params->>'addresses')::int = 0`, a.Tenant) != 1 {
		t.Error("A did not get one cleanup_done notice with its counts")
	}
	if r.count(`SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'cleanup_done'`, b.Tenant) != 0 {
		t.Error("B got a notice")
	}

	// A run after a restart (a new Runner has no memory of the day) removes the new idle client and does not repeat the day's notice.
	r.runner = r.newRunner(nil)
	r.addClient(a.Tenant, a.Endpoint, "idle2", "", 40)
	r.run(periodic.JobCleanup)
	if r.hasClient(a.Tenant, "idle2") {
		t.Error("the second run did not remove an idle client")
	}
	if r.count(`SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'cleanup_done'`, a.Tenant) != 1 {
		t.Error("the same day's notice was written twice")
	}
}

func TestCleanupStopsWhenTheHubCannotVouchForThePeriod(t *testing.T) {
	r := newRig(t)
	a := r.env.A
	r.clean(30, 30)
	r.addClient(a.Tenant, a.Endpoint, "idle", "", 40)
	// Coverage only for the last 20 days: too few rows to reach a 30-day point.
	r.env.Exec(t, `DELETE FROM ctrlz.activity_coverage`)
	r.env.Exec(t, `INSERT INTO ctrlz.activity_coverage (hour, checks)
		SELECT h, 12 FROM generate_series(date_trunc('hour', now()) - interval '20 days', date_trunc('hour', now()), interval '1 hour') AS h`)
	r.run(periodic.JobCleanup)
	if !r.hasClient(a.Tenant, "idle") {
		t.Error("a client went with 20 days of coverage and a 30-day setting")
	}
	// A gap of 25 hours inside the 40 days stops it too; one of 24 does not.
	r.coverEvery()
	r.env.Exec(t, `DELETE FROM ctrlz.activity_coverage WHERE hour BETWEEN date_trunc('hour', now()) - interval '10 days 25 hours' AND date_trunc('hour', now()) - interval '10 days 1 hour'`)
	r.run(periodic.JobCleanup)
	if !r.hasClient(a.Tenant, "idle") {
		t.Error("a client went with a coverage gap of 25 hours")
	}
	r.coverEvery()
	r.env.Exec(t, `DELETE FROM ctrlz.activity_coverage WHERE hour BETWEEN date_trunc('hour', now()) - interval '10 days 24 hours' AND date_trunc('hour', now()) - interval '10 days 1 hour'`)
	r.run(periodic.JobCleanup)
	if r.hasClient(a.Tenant, "idle") {
		t.Error("a gap of 24 hours stopped the job")
	}
}

func TestCleanupKeepsWhatWasSeenWithinNDaysAndAnHourOfAMissingHour(t *testing.T) {
	r := newRig(t)
	a := r.env.A
	r.coverEvery()
	r.env.Exec(t, `DELETE FROM ctrlz.activity_coverage WHERE hour = date_trunc('hour', now()) - interval '5 days'`)
	r.clean(30, nil)
	r.addClient(a.Tenant, a.Endpoint, "edge", "", 0)
	// 30 days and 30 minutes ago: inside the 30 days plus the hour that was not covered, so it stays; 31 days goes.
	r.env.Exec(t, `UPDATE ctrlz.clients SET last_seen_at = now() - interval '30 days 30 minutes' WHERE tenant_id = $1 AND label = 'edge'`, a.Tenant)
	r.addClient(a.Tenant, a.Endpoint, "old", "", 31)
	r.run(periodic.JobCleanup)
	if !r.hasClient(a.Tenant, "edge") || r.hasClient(a.Tenant, "old") {
		t.Error("the missing hour did not move the point back by its own length")
	}
}

func TestCleanupLeavesAnEndpointWhoseActivityWasDropped(t *testing.T) {
	r := newRig(t)
	a := r.env.A
	r.coverEvery()
	r.clean(30, nil)
	r.addClient(a.Tenant, a.Endpoint, "idle", "", 40)
	r.env.Exec(t, `UPDATE ctrlz.endpoints SET activity_lossy_at = now() - interval '1 day' WHERE id = $1`, a.Endpoint)
	r.run(periodic.JobCleanup)
	if !r.hasClient(a.Tenant, "idle") {
		t.Error("a client of an Endpoint with a recent drop went")
	}
	// A drop from before the point leaves the Endpoint in.
	r.runner = r.newRunner(nil) // the first run finished the day for the tenant; a restart forgets it
	r.env.Exec(t, `UPDATE ctrlz.endpoints SET activity_lossy_at = now() - interval '60 days' WHERE id = $1`, a.Endpoint)
	r.run(periodic.JobCleanup)
	if r.hasClient(a.Tenant, "idle") {
		t.Error("a drop older than the point kept the Endpoint out")
	}
}

func TestCleanupCapsRowsPerEndpointAndPerTenant(t *testing.T) {
	r := newRig(t)
	a := r.env.A
	r.coverEvery()
	r.clean(30, nil)
	r.env.Exec(t, `INSERT INTO ctrlz.clients (tenant_id, endpoint_id, label, last_seen_at)
		SELECT $1, $2, 'c' || g, now() - interval '40 days' FROM generate_series(1, 650) g`, a.Tenant, a.Endpoint)
	r.run(periodic.JobCleanup)
	if got := r.count(`SELECT count(*) FROM ctrlz.clients WHERE tenant_id = $1`, a.Tenant); got != 150 {
		t.Errorf("%d clients left of 650, want 150 (500 removed in a run)", got)
	}
	// C4-r1-4: a repeat of the run the same UTC day (the runner retries a day that did not end clean every tick) is the same
	// day, so the cap of 500 holds for the day and not for the attempt.
	r.run(periodic.JobCleanup)
	if got := r.count(`SELECT count(*) FROM ctrlz.clients WHERE tenant_id = $1`, a.Tenant); got != 150 {
		t.Errorf("%d clients left after a second run the same day, want 150", got)
	}
}

// blockAddressDeletes makes every delete of an authorized address fail, so that a tenant's run ends with an error after its
// clients went: the day of that tenant is then not finished and the runner retries it.
func (r *rig) blockAddressDeletes() {
	r.t.Helper()
	r.env.Exec(r.t, `CREATE FUNCTION ctrlz.test_block_address_delete() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'blocked by the test'; END $$`)
	r.env.Exec(r.t, `CREATE TRIGGER test_block_address_delete BEFORE DELETE ON ctrlz.authorized_ips FOR EACH ROW EXECUTE FUNCTION ctrlz.test_block_address_delete()`)
}

// addEndpoint gives tenant A one more Endpoint with the id it is told, so that a test can fix the order the job walks them in
// (it lists them by id).
func (r *rig) addEndpoint(tenant, profile, id any, name string) {
	r.t.Helper()
	rid, err := identity.NewResolverID()
	if err != nil {
		r.t.Fatal(err)
	}
	r.env.Exec(r.t, `INSERT INTO ctrlz.endpoints (tenant_id, id, name, type, resolver_id, profile_id)
		VALUES ($1, $2, $3, (SELECT key FROM ctrlz.endpoint_types ORDER BY position LIMIT 1), $4, $5)`, tenant, id, name, rid, profile)
}

// C4-r3-1: a tenant whose run failed after the caps were partly spent goes on from the day's counts on the retry. The same Runner
// runs twice, so the memory is the one under test. The first Endpoint in id order is A's seeded one with an old address that
// cannot be deleted, so every run of the tenant fails; the second holds 650 idle clients. Without the day's per-Endpoint count the
// retry would remove the other 150.
func TestCleanupEndpointCapHoldsOnTheRetryOfATenantThatFailed(t *testing.T) {
	r := newRig(t)
	a := r.env.A
	r.coverEvery()
	r.clean(30, 30)
	r.blockAddressDeletes()
	heavy := uuid.MustParse("ffffffff-ffff-4fff-bfff-ffffffffffff") // after every UUIDv7 of the seed
	r.addEndpoint(a.Tenant, a.Profile, heavy, "heavy")
	r.addAddress(a.Tenant, a.Endpoint, "203.0.113.1/32", "secure_dns", false, 40)
	r.env.Exec(t, `INSERT INTO ctrlz.clients (tenant_id, endpoint_id, label, last_seen_at)
		SELECT $1, $2, 'c' || g, now() - interval '40 days' FROM generate_series(1, 650) g`, a.Tenant, heavy)
	clients := func() int { return r.count(`SELECT count(*) FROM ctrlz.clients WHERE tenant_id = $1`, a.Tenant) }

	if err := r.runner.RunJob(r.env.Ctx, periodic.JobCleanup); err == nil {
		t.Fatal("the run did not fail with the address delete blocked")
	}
	if got := clients(); got != 150 {
		t.Fatalf("%d clients left of 650 after the first run, want 150", got)
	}
	if err := r.runner.RunJob(r.env.Ctx, periodic.JobCleanup); err == nil {
		t.Fatal("the retry did not fail with the address delete blocked")
	}
	if got := clients(); got != 150 {
		t.Errorf("%d clients left after the retry, want 150: the Endpoint's cap of 500 holds for the day", got)
	}
}

// The tenant's own cap is seeded from the day's counts the same way. Five Endpoints hold 450 idle clients each, under the cap of
// 500 apiece and over the tenant's 2,000 together, and each has an old address that cannot be deleted. The first run removes
// 2,000 and fails; without the seed the retry, whose budget would start at zero, would remove the 250 that remain on the last.
func TestCleanupTenantCapHoldsOnTheRetryOfATenantThatFailed(t *testing.T) {
	r := newRig(t)
	a := r.env.A
	r.coverEvery()
	r.clean(30, 30)
	r.blockAddressDeletes()
	eps := []any{a.Endpoint}
	for i := 1; i < 5; i++ {
		id := uuid.New()
		r.addEndpoint(a.Tenant, a.Profile, id, fmt.Sprintf("extra%d", i))
		eps = append(eps, id)
	}
	for i, ep := range eps {
		r.env.Exec(t, `INSERT INTO ctrlz.clients (tenant_id, endpoint_id, label, last_seen_at)
			SELECT $1, $2, 'c' || $3::int || '_' || g, now() - interval '40 days' FROM generate_series(1, 450) g`, a.Tenant, ep, i)
		r.addAddress(a.Tenant, ep, fmt.Sprintf("203.0.113.%d/32", i+1), "secure_dns", false, 40)
	}
	clients := func() int { return r.count(`SELECT count(*) FROM ctrlz.clients WHERE tenant_id = $1`, a.Tenant) }

	if err := r.runner.RunJob(r.env.Ctx, periodic.JobCleanup); err == nil {
		t.Fatal("the run did not fail with the address delete blocked")
	}
	if got := clients(); got != 250 {
		t.Fatalf("%d clients left of 2250 after the first run, want 250 (2000 removed)", got)
	}
	// The retry has nothing left to spend, so it may end clean; what it must not do is remove more.
	_ = r.runner.RunJob(r.env.Ctx, periodic.JobCleanup)
	if got := clients(); got != 250 {
		t.Errorf("%d clients left after the retry, want 250: the tenant's cap of 2,000 holds for the day", got)
	}
}

func (r *rig) addAddress(tenant, endpoint any, cidr, source string, opt bool, daysAgo int) {
	r.t.Helper()
	r.env.Exec(r.t, `INSERT INTO ctrlz.authorized_ips (tenant_id, endpoint_id, cidr, source, cleanup_opt_in, last_seen_at)
		VALUES ($1, $2, $3, $4, $5, now() - make_interval(days => $6))`, tenant, endpoint, cidr, source, opt, daysAgo)
}

func (r *rig) hasAddress(tenant any, cidr string) bool {
	r.t.Helper()
	return r.count(`SELECT count(*) FROM ctrlz.authorized_ips WHERE tenant_id = $1 AND cidr = $2`, tenant, cidr) == 1
}

func TestCleanupAddressesAndEachExclusion(t *testing.T) {
	r := newRig(t)
	a, b := r.env.A, r.env.B
	r.coverEvery()
	r.clean(nil, 30)
	for _, tn := range []struct{ tenant, ep any }{{a.Tenant, a.Endpoint}, {b.Tenant, b.Endpoint}} {
		r.addAddress(tn.tenant, tn.ep, "203.0.113.1/32", "secure_dns", false, 40) // removable
		r.addAddress(tn.tenant, tn.ep, "203.0.113.2/32", "secure_dns", false, 1)  // seen recently
		r.addAddress(tn.tenant, tn.ep, "203.0.113.3/32", "manual", false, 40)     // manual without opt-in
		r.addAddress(tn.tenant, tn.ep, "203.0.113.4/32", "manual", true, 40)      // manual with opt-in: removable
		r.addAddress(tn.tenant, tn.ep, "203.0.113.5/32", "ddns", false, 40)       // removable: no host answers with it
		r.addAddress(tn.tenant, tn.ep, "203.0.113.6/32", "secure_dns", false, 40) // a login came from it
		r.addAddress(tn.tenant, tn.ep, "203.0.113.7/32", "secure_dns", false, 40) // inside an active claim
		r.env.Exec(t, `INSERT INTO ctrlz.tenant_audit_log (tenant_id, user_id, action, ip) SELECT $1, id, 'login', '203.0.113.6' FROM ctrlz.users WHERE tenant_id = $1 LIMIT 1`, tn.tenant)
	}
	// One claim: an active prefix is unique across tenants (the exclusion constraint), so only A holds this one.
	r.env.Exec(t, `INSERT INTO ctrlz.ip_claims (tenant_id, endpoint_id, cidr, state, source, proof_method, proven_at)
		VALUES ($1, $2, '203.0.113.7/32', 'active', 'link', 'link', now())`, a.Tenant, a.Endpoint)
	// A ddns row whose host still answers with its address stays; a manual row with a null last_seen_at is judged by its creation.
	r.env.Exec(t, `INSERT INTO ctrlz.endpoint_ddns_hosts (tenant_id, id, endpoint_id, hostname, last_ips) VALUES ($1, gen_random_uuid(), $2, 'router.example.test', ARRAY['203.0.113.8']::inet[])`, a.Tenant, a.Endpoint)
	r.env.Exec(t, `INSERT INTO ctrlz.authorized_ips (tenant_id, endpoint_id, cidr, source, ddns_host_id, last_seen_at)
		SELECT $1, $2, '203.0.113.8/32', 'ddns', id, now() - interval '40 days' FROM ctrlz.endpoint_ddns_hosts WHERE tenant_id = $1 AND hostname = 'router.example.test'`, a.Tenant, a.Endpoint)
	r.env.Exec(t, `INSERT INTO ctrlz.authorized_ips (tenant_id, endpoint_id, cidr, source, cleanup_opt_in, created_at) VALUES ($1, $2, '203.0.113.9/32', 'manual', true, now() - interval '40 days')`, a.Tenant, a.Endpoint)

	r.run(periodic.JobCleanup)

	for _, gone := range []string{"203.0.113.1/32", "203.0.113.4/32", "203.0.113.5/32", "203.0.113.9/32"} {
		if r.hasAddress(a.Tenant, gone) {
			t.Errorf("the address %s stayed", gone)
		}
	}
	for _, kept := range []string{"203.0.113.2/32", "203.0.113.3/32", "203.0.113.6/32", "203.0.113.7/32", "203.0.113.8/32"} {
		if !r.hasAddress(a.Tenant, kept) {
			t.Errorf("the address %s went", kept)
		}
	}
	if r.count(`SELECT count(*) FROM ctrlz.authorized_ips WHERE tenant_id = $1`, b.Tenant) != 7 {
		t.Error("tenant B's addresses changed with its setting off")
	}
	if r.count(`SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'cleanup_done' AND (params->>'addresses')::int = 4`, a.Tenant) != 1 {
		t.Error("the notice does not say four addresses")
	}
}

func TestCleanupNeverTakesTheLastAddressOfAnEndpointThatRequiresOne(t *testing.T) {
	r := newRig(t)
	a := r.env.A
	r.coverEvery()
	r.clean(nil, 30)
	r.env.Exec(t, `UPDATE ctrlz.endpoints SET require_authorized_ips = true WHERE id = $1`, a.Endpoint)
	r.addAddress(a.Tenant, a.Endpoint, "203.0.113.1/32", "secure_dns", false, 50)
	r.addAddress(a.Tenant, a.Endpoint, "203.0.113.2/32", "secure_dns", false, 40)
	r.addAddress(a.Tenant, a.Endpoint, "203.0.113.3/32", "secure_dns", false, 45)
	r.run(periodic.JobCleanup)
	if got := r.count(`SELECT count(*) FROM ctrlz.authorized_ips WHERE tenant_id = $1`, a.Tenant); got != 1 {
		t.Fatalf("%d addresses left, want the one seen last", got)
	}
	if !r.hasAddress(a.Tenant, "203.0.113.2/32") {
		t.Error("the address kept is not the one seen last")
	}
	r.runner = r.newRunner(nil) // so that the second run reaches the Require rule and does not skip the tenant
	r.run(periodic.JobCleanup)
	if !r.hasAddress(a.Tenant, "203.0.113.2/32") {
		t.Error("a second run took the last address")
	}
}

// C4-r2-3: a tenant whose day never ends clean (here an address delete that always fails) still hears what the job removed from
// it, when the UTC day changes and the memory of the day is dropped. Tenant B has the setting off and hears nothing.
func TestCleanupTellsATenantWhoseDayNeverEndedClean(t *testing.T) {
	r := newRig(t)
	a, b := r.env.A, r.env.B
	r.clean(30, 30)
	r.env.Exec(t, `UPDATE ctrlz.tenants SET client_cleanup_days = NULL, ip_cleanup_days = NULL WHERE id = $1`, b.Tenant)
	r.addClient(a.Tenant, a.Endpoint, "idle", "", 40)
	r.addClient(b.Tenant, b.Endpoint, "idle", "", 40)
	r.addAddress(a.Tenant, a.Endpoint, "203.0.113.1/32", "secure_dns", false, 40)
	r.blockAddressDeletes()

	// Coverage reaches a day and more into the future, so that the run on the clock moved ahead still finds the hub vouching.
	r.env.Exec(t, `DELETE FROM ctrlz.activity_coverage`)
	r.env.Exec(t, `INSERT INTO ctrlz.activity_coverage (hour, checks)
		SELECT h, 12 FROM generate_series(date_trunc('hour', now()) - interval '42 days', date_trunc('hour', now()) + interval '30 hours', interval '1 hour') AS h`)
	var ahead time.Duration
	runner := r.newRunner(func() time.Time { return time.Now().Add(ahead) })

	if err := runner.Cleanup(r.env.Ctx); err == nil {
		t.Fatal("the run did not fail with the address delete blocked")
	}
	if r.hasClient(a.Tenant, "idle") {
		t.Fatal("the client was not removed before the address failed")
	}
	if r.count(`SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'cleanup_done'`, a.Tenant) != 0 {
		t.Fatal("the notice was written before the day ended and before a clean run")
	}

	// The next UTC day: the run fails again, and first tells A what the day before removed.
	ahead = 25 * time.Hour
	if err := runner.Cleanup(r.env.Ctx); err == nil {
		t.Fatal("the second day's run did not fail with the address delete blocked")
	}
	if r.count(`SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'cleanup_done' AND (params->>'clients')::int = 1 AND (params->>'addresses')::int = 0`, a.Tenant) != 1 {
		t.Error("A was not told of the client the unfinished day removed")
	}
	if r.count(`SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'cleanup_done'`, b.Tenant) != 0 {
		t.Error("B got a notice with its setting off")
	}
	if !r.hasClient(b.Tenant, "idle") {
		t.Error("B's client went with its setting off")
	}
}

// C4-r3-2: the notice of a day that never ended clean does not wait for this worker to win the next day's lease. The schedule
// runs FlushCleanupDay at the start of every attempt, won or lost, so a worker that lost the midnight race still tells. Here
// only that call is made on the second day, and Cleanup is not.
func TestCleanupDayNoticeIsToldWithoutTheLease(t *testing.T) {
	r := newRig(t)
	a := r.env.A
	r.clean(30, 30)
	r.addClient(a.Tenant, a.Endpoint, "idle", "", 40)
	r.addAddress(a.Tenant, a.Endpoint, "203.0.113.1/32", "secure_dns", false, 40)
	r.blockAddressDeletes()
	r.env.Exec(t, `DELETE FROM ctrlz.activity_coverage`)
	r.env.Exec(t, `INSERT INTO ctrlz.activity_coverage (hour, checks)
		SELECT h, 12 FROM generate_series(date_trunc('hour', now()) - interval '42 days', date_trunc('hour', now()) + interval '30 hours', interval '1 hour') AS h`)
	var ahead time.Duration
	runner := r.newRunner(func() time.Time { return time.Now().Add(ahead) })
	notices := func() int {
		return r.count(`SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'cleanup_done' AND (params->>'clients')::int = 1`, a.Tenant)
	}

	if err := runner.Cleanup(r.env.Ctx); err == nil {
		t.Fatal("the run did not fail with the address delete blocked")
	}
	runner.FlushCleanupDay(r.env.Ctx)
	if notices() != 0 {
		t.Fatal("the notice was written on the day itself")
	}
	ahead = 25 * time.Hour
	runner.FlushCleanupDay(r.env.Ctx)
	if notices() != 1 {
		t.Error("the unfinished day was not told at the next day's first attempt")
	}
	runner.FlushCleanupDay(r.env.Ctx)
	if notices() != 1 {
		t.Error("the day was told twice")
	}
}
