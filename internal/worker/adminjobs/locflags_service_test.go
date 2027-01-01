package adminjobs_test

import (
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/locations"
	"github.com/Kup1ng/CtrlZ-Panel/internal/profiles"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store/catalogtest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/worker/adminjobs"
)

// The location flag of a service (p4b-proxy 6.3, T-401-isolation-1 and T-401-backend-1): right after the service was switched off and
// on, and after a person's write that meets a recomputation. A person's writes go through profiles.Env as the tenant role, and the
// recomputation through the job as the worker role. Tenant A redirects to Frankfurt, which comes and goes; tenant B is the control,
// so a judgement that leaked from one account to the other shows.

// flagRig is a rig with Frankfurt and Amsterdam on both nodes of the global pair.
type flagRig struct {
	*rig
	tenant *store.Store
	worker *store.Store
	person *profiles.Env
}

func newFlagRig(t *testing.T) *flagRig {
	t.Helper()
	base := newRig(t, adminjobs.Config{})
	r := &flagRig{rig: base, tenant: base.env.Tenant(t), worker: base.env.Worker(t),
		person: &profiles.Env{Catalog: locations.Store{}, Clock: appclock.Func(time.Now)}}
	r.env.Exec(t, `INSERT INTO ctrlz.locations (id, wire_id, country_code, city) VALUES ($1, 2, 'NL', 'Amsterdam')`, seedLoc2)
	r.config(seedNode1, seedLoc1, "de-1")
	r.config(seedNode2, seedLoc1, "de-2")
	r.config(seedNode1, seedLoc2, "nl-1")
	r.config(seedNode2, seedLoc2, "nl-2")
	return r
}

// redirect is the request of the service card: vimeo, switched on or off, redirected to the location. The switch of the card sends
// the stored destination again, which the write path treats as unchanged.
func (r *flagRig) redirect(tx store.Tx, id catalogtest.SeedIDs, on bool, loc string) error {
	_, err := r.person.SetServices(tx, id.Profile, []string{"vimeo"}, profiles.ServiceState{Enabled: on,
		Act: profiles.Act{Action: "redirect", Target: profiles.Target{Kind: "location", LocationID: uuid.MustParse(loc)}}})
	return err
}

func (r *flagRig) set(id catalogtest.SeedIDs, on bool, loc string) {
	r.t.Helper()
	if err := r.tenant.WithTenant(r.env.Ctx, id.Tenant, store.TxOpts{}, func(tx store.Tx) error {
		return r.redirect(tx, id, on, loc)
	}); err != nil {
		r.t.Fatal(err)
	}
}

func (r *flagRig) flagged(id catalogtest.SeedIDs) bool {
	r.t.Helper()
	return r.flagMap(id.Tenant)["service:vimeo"]
}

func (r *flagRig) frankfurtLeaves() {
	r.t.Helper()
	r.env.Exec(r.t, `DELETE FROM ctrlz.node_location_configs WHERE node_id = $1 AND tag = 'de-2'`, seedNode2)
}

func (r *flagRig) recompute() {
	r.t.Helper()
	id := r.queue(adminjobs.KindLocationsChanged, map[string]string{})
	if n := r.runOnce(); n != 1 {
		r.t.Fatalf("ran %d jobs", n)
	}
	if state, _ := r.job(id); state != "done" {
		r.t.Fatalf("job state %s", state)
	}
}

// Both orders of T-401-isolation-1. Caught: the job reading only enabled services (s.enabled in qLocServiceTargets), which leaves
// the flag of a service as it was when it was switched off, since switching it on writes the same destination and keeps the flag.
func TestServiceFlagFollowsAvailabilityWhileTheServiceIsOff(t *testing.T) {
	r := newFlagRig(t)
	a, b := r.env.A, r.env.B
	r.set(a, true, seedLoc1)
	r.set(b, true, seedLoc2)
	want := func(step string, flagA bool) {
		t.Helper()
		if got := r.flagged(a); got != flagA {
			t.Errorf("%s: tenant A's flag is %v, want %v", step, got, flagA)
		}
		if r.flagged(b) {
			t.Errorf("%s: tenant B's service to a location that stayed is flagged", step)
		}
	}

	// Flagged, switched off, the location returns, switched on.
	r.frankfurtLeaves()
	r.recompute()
	want("Frankfurt left", true)
	r.set(a, false, seedLoc1)
	r.set(b, false, seedLoc2)
	r.config(seedNode2, seedLoc1, "de-2")
	r.recompute()
	want("Frankfurt returned while the service was off", false)
	r.set(a, true, seedLoc1)
	r.set(b, true, seedLoc2)
	want("switched on again", false)

	// Switched off while clear, the location leaves, switched on.
	r.set(a, false, seedLoc1)
	r.set(b, false, seedLoc2)
	r.frankfurtLeaves()
	r.recompute()
	want("Frankfurt left while the service was off", true)
	r.set(a, true, seedLoc1)
	r.set(b, true, seedLoc2)
	want("switched on without it", true)
}

// T-401-backend-1 through the whole job: the person's write holds the service row while the job, which read the old destination, waits
// to write its flag. Once the write commits the job's statement must judge the new destination. Caught: a flag decided from the
// destination an earlier statement read (the old `SET location_unavailable = $4 ... WHERE location_unavailable <> $4`), which lands
// Frankfurt's flag on the redirect to Amsterdam the person just saved.
func TestServiceFlagWhenTheDestinationChangesDuringTheRecomputation(t *testing.T) {
	r := newFlagRig(t)
	a, b := r.env.A, r.env.B
	r.set(a, true, seedLoc1)
	r.set(b, true, seedLoc1)
	r.frankfurtLeaves()

	written, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	person := make(chan error, 1)
	go func() {
		person <- r.tenant.WithTenant(r.env.Ctx, a.Tenant, store.TxOpts{}, func(tx store.Tx) error {
			if err := r.redirect(tx, a, true, seedLoc2); err != nil {
				return err
			}
			close(written)
			<-release
			return nil
		})
	}()
	defer free()
	select {
	case <-written:
	case err := <-person:
		t.Fatalf("tenant A's write ended early: %v", err)
	}

	id := r.queue(adminjobs.KindLocationsChanged, map[string]string{})
	job := make(chan error, 1)
	go func() {
		_, err := r.runner.RunOnce(r.env.Ctx)
		job <- err
	}()
	// The job is parked on the service row: it has read the destination Frankfurt and not yet written.
	if err := r.env.AwaitLockWaiters(1); err != nil {
		t.Fatal(err)
	}
	free()
	if err := <-person; err != nil {
		t.Fatalf("tenant A's write: %v", err)
	}
	if err := <-job; err != nil {
		t.Fatalf("the job: %v", err)
	}
	if state, _ := r.job(id); state != "done" {
		t.Fatalf("job state %s", state)
	}

	if r.flagged(a) {
		t.Error("tenant A's redirect to Amsterdam, saved during the run, carries the flag of the old destination")
	}
	if !r.flagged(b) {
		t.Error("tenant B's redirect to Frankfurt was not flagged by the same run")
	}
}

// The same finding with the write committed between the job's read and its write statement. Caught: a statement that writes the flag
// for a set of locations without looking at the destination the row holds now.
func TestServiceFlagIsJudgedOnTheDestinationTheRowHoldsWhenWritten(t *testing.T) {
	r := newFlagRig(t)
	a, b := r.env.A, r.env.B
	r.set(a, true, seedLoc1)
	r.set(b, true, seedLoc1)
	amsterdam := []uuid.UUID{uuid.MustParse(seedLoc2)} // what is left once Frankfurt is gone

	// A moves to Amsterdam behind the job's read and must stay clear; B stays on Frankfurt and must be flagged by the same statement.
	for _, c := range []struct {
		id    catalogtest.SeedIDs
		moves bool
		flag  bool
	}{{a, true, false}, {b, false, true}} {
		err := r.worker.WithTenant(r.env.Ctx, c.id.Tenant, store.TxOpts{}, func(tx store.Tx) error {
			targets, err := tx.LocationServiceTargets(c.id.Profile)
			if err != nil {
				return err
			}
			if len(targets) != 1 || targets[0].Slug != "vimeo" {
				t.Fatalf("targets %+v, want vimeo alone", targets)
			}
			if c.moves {
				r.set(c.id, true, seedLoc2) // a transaction of its own, committed before the statement below
			}
			changed, err := tx.LocationServiceFlag(c.id.Profile, "vimeo", amsterdam)
			if changed != c.flag {
				t.Errorf("the statement changed the row: %v, want %v", changed, c.flag)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if got := r.flagged(c.id); got != c.flag {
			t.Errorf("flag %v, want %v", got, c.flag)
		}
	}
}

// The other direction of the same race: the job commits between the read and the write of a person's switch, so the flag the switch
// read is old. Caught: the upsert writing its caller's copy of the flag for a destination it did not change
// (location_unavailable = EXCLUDED.location_unavailable).
func TestSwitchingAServiceDoesNotWriteBackAFlagTheJobChanged(t *testing.T) {
	r := newFlagRig(t)
	a, b := r.env.A, r.env.B
	for _, id := range []catalogtest.SeedIDs{a, b} {
		r.service(id.Tenant, id.Profile, "vimeo", "location", seedLoc1, true) // flagged, while Frankfurt is back
	}
	both := []uuid.UUID{uuid.MustParse(seedLoc1), uuid.MustParse(seedLoc2)}

	// write switches A's service off with the destination and the flag given, after the job cleared the flag behind its read.
	write := func(clear bool, loc string, flag bool) {
		t.Helper()
		err := r.tenant.WithTenant(r.env.Ctx, a.Tenant, store.TxOpts{}, func(tx store.Tx) error {
			pw, won, err := tx.ProfileGuard(a.Profile)
			if err != nil || !won.Yes() {
				t.Fatalf("guard: %v %v", won.Yes(), err)
			}
			rows, err := tx.Services(a.Profile)
			if err != nil {
				return err
			}
			var row store.ServiceRow
			for _, s := range rows {
				if s.Slug == "vimeo" {
					row = s
				}
			}
			if clear {
				if !row.LocationUnavailable {
					t.Fatal("the switch did not read the old flag")
				}
				if err := r.worker.WithTenant(r.env.Ctx, a.Tenant, store.TxOpts{}, func(w store.Tx) error {
					_, err := w.LocationServiceFlag(a.Profile, "vimeo", both)
					return err
				}); err != nil {
					return err
				}
			}
			row.Enabled, row.Target.LocationID, row.LocationUnavailable = false, uuid.MustParse(loc), flag
			return tx.ServiceUpsert(pw, row)
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	write(true, seedLoc1, true)
	if r.flagged(a) {
		t.Error("the switch wrote back the flag the job had cleared")
	}
	if !r.flagged(b) {
		t.Error("tenant B's row was touched")
	}
	// A new destination brings its own judgement.
	write(false, seedLoc2, true)
	if !r.flagged(a) {
		t.Error("the flag of a new destination was not written")
	}
}

// The same for a rule, a Folder Rule and the Default Rule (T-401): a person's write that changes something else read the row while its
// flag was old, the worker cleared it, and the write then lands. Tenant B holds the same three rows and no run of its own, so a write
// that reached another account shows. Each subtest is caught by its statement writing the caller's copy of the flag for a destination
// it did not change (qRuleUpdate, qFolderUpdate, qOptionsSet).
func TestAPersonsWriteDoesNotWriteBackAFlagTheJobChanged(t *testing.T) {
	r := newFlagRig(t)
	a, b := r.env.A, r.env.B
	de, both := uuid.MustParse(seedLoc1), []uuid.UUID{uuid.MustParse(seedLoc1), uuid.MustParse(seedLoc2)}
	for _, id := range []catalogtest.SeedIDs{a, b} {
		r.rule(id.Tenant, id.Profile, "w-rule", "redirect", "location", seedLoc1, true) // flagged, while Frankfurt is back
		r.folder(id.Tenant, id.Profile, "w-folder", "redirect", "location", seedLoc1, true)
		r.env.Exec(t, `INSERT INTO ctrlz.profile_options (tenant_id, profile_id, default_action, default_target_kind, default_target_location_id, default_location_unavailable)
VALUES ($1, $2, 'redirect', 'location', $3, true)
ON CONFLICT (tenant_id, profile_id) DO UPDATE SET default_action = 'redirect', default_target_kind = 'location', default_target_location_id = $3,
  default_target_ipv4 = NULL, default_target_ipv6 = NULL, default_target_host = NULL, default_location_unavailable = true`, id.Tenant, id.Profile, seedLoc1)
	}

	// Each case reads its row, lets the job run and returns the write of what was read, to the destination given.
	type write func(to uuid.UUID, flag bool) error
	cases := []struct {
		name string
		read func(tx store.Tx, pw store.ProfileWrite) (write, bool, error)
	}{
		{"rule", func(tx store.Tx, pw store.ProfileWrite) (write, bool, error) {
			rows, err := tx.RulesAll(a.Profile)
			for _, row := range rows {
				if row.Key == "w-rule" {
					return func(to uuid.UUID, flag bool) error {
						row.Enabled, row.Target.LocationID, row.LocationUnavailable = false, to, flag
						_, err := tx.RuleUpdate(pw, row)
						return err
					}, row.LocationUnavailable, err
				}
			}
			t.Fatalf("no rule: %v", err)
			return nil, false, err
		}},
		{"folder", func(tx store.Tx, pw store.ProfileWrite) (write, bool, error) {
			rows, err := tx.FoldersBare(a.Profile)
			for _, row := range rows {
				if row.Name == "w-folder" {
					return func(to uuid.UUID, flag bool) error {
						row.Target.LocationID, row.LocationUnavailable = to, flag
						_, err := tx.FolderUpdate(pw, row)
						return err
					}, row.LocationUnavailable, err
				}
			}
			t.Fatalf("no folder: %v", err)
			return nil, false, err
		}},
		{"default", func(tx store.Tx, pw store.ProfileWrite) (write, bool, error) {
			row, _, err := tx.Options(a.Profile)
			return func(to uuid.UUID, flag bool) error {
				row.DefaultTarget.LocationID, row.DefaultLocationUnavailable = to, flag
				return tx.OptionsSet(pw, row)
			}, row.DefaultLocationUnavailable, err
		}},
	}
	flag := func(id catalogtest.SeedIDs, name string) bool {
		t.Helper()
		var v bool
		err := r.tenant.WithTenant(r.env.Ctx, id.Tenant, store.TxOpts{}, func(tx store.Tx) error {
			switch name {
			case "rule":
				rows, err := tx.RulesAll(id.Profile)
				for _, row := range rows {
					if row.Key == "w-rule" {
						v = row.LocationUnavailable
					}
				}
				return err
			case "folder":
				rows, err := tx.FoldersBare(id.Profile)
				for _, row := range rows {
					if row.Name == "w-folder" {
						v = row.LocationUnavailable
					}
				}
				return err
			default:
				row, _, err := tx.Options(id.Profile)
				v = row.DefaultLocationUnavailable
				return err
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// person writes to the destination and flag given after the job ran behind its read.
			person := func(to uuid.UUID, stale bool, clear bool) {
				t.Helper()
				err := r.tenant.WithTenant(r.env.Ctx, a.Tenant, store.TxOpts{}, func(tx store.Tx) error {
					pw, won, err := tx.ProfileGuard(a.Profile)
					if err != nil || !won.Yes() {
						t.Fatalf("guard: %v %v", won.Yes(), err)
					}
					put, read, err := c.read(tx, pw)
					if err != nil {
						return err
					}
					if clear {
						if !read {
							t.Fatal("the write did not read the old flag")
						}
						if err := r.worker.WithTenant(r.env.Ctx, a.Tenant, store.TxOpts{}, func(w store.Tx) error {
							_, err := w.LocationFlagsApply(a.Profile, both)
							return err
						}); err != nil {
							return err
						}
					}
					return put(to, stale)
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			// The job above clears all three rows at once, so each case raises its own again.
			r.env.Exec(t, `UPDATE ctrlz.rules SET location_unavailable = true WHERE tenant_id = $1 AND rule_key = 'w-rule'`, a.Tenant)
			r.env.Exec(t, `UPDATE ctrlz.rule_folders SET location_unavailable = true WHERE tenant_id = $1 AND name = 'w-folder'`, a.Tenant)
			r.env.Exec(t, `UPDATE ctrlz.profile_options SET default_location_unavailable = true WHERE tenant_id = $1 AND profile_id = $2`, a.Tenant, a.Profile)

			person(de, true, true)
			if flag(a, c.name) {
				t.Error("the write put back the flag the job had cleared")
			}
			if !flag(b, c.name) {
				t.Error("tenant B's row was touched")
			}
			// A new destination brings its own judgement.
			person(uuid.MustParse(seedLoc2), true, false)
			if !flag(a, c.name) {
				t.Error("the flag of a new destination was not written")
			}
		})
	}
}
