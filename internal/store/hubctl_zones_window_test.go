package store_test

import (
	"slices"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubctl"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// T-345: the zones a node is told to serve across the transition window of a domain change, from the row to the list. The hubctl test
// of the same name builds its HubConfigRead by hand, so it cannot see HubConfigLoad drop or swap the columns it reads. This one writes the
// domain_settings row, reads it back through HubConfigLoad as the hub's own login, and then feeds that read to the hub's ConfigBuilder.
// This is an external test package, so hubctl (which imports store) can be imported without a cycle. Container test: it runs on GitHub (D69).
//
// Mutations the assertions fail on:
//   - HubConfigLoad stops copying transition_until into PrevUntil: the PrevUntil check, and the two-zone list (an old zone with a zero
//     until is never live).
//   - HubConfigLoad scans dns_zone and prev_dns_zone into each other's field: the DNSZone and PrevZone checks, because the two names
//     differ. The list order cannot catch a swap (Zones returns the sorted list, [alpha, zulu] either way), so only those two checks do.
//   - a NULL transition_until read as anything but a zero time (for example the epoch or the scan error kept): the IsZero check.
//   - a NULL prev_dns_zone read as something other than "": the PrevZone == "" check and the single-zone list.
func TestHubConfigLoadCarriesTheTransitionWindowToTheZoneList(t *testing.T) {
	f := newFixture(t)
	hub := f.db.Store(f.ctx, t, store.RoleHub)
	const oldZone, newZone = "dns.zulu.ir", "dns.alpha.ir" // distinct names; Zones sorts, so the list is [new, old]
	until := time.Date(2026, 12, 1, 8, 30, 15, 0, time.UTC)

	if err := f.db.Exec(f.ctx, `UPDATE ctrlz.domain_settings SET dns_zone = $1, prev_dns_zone = $2, transition_until = $3`, newZone, oldZone, until); err != nil {
		t.Fatal(err)
	}
	r, err := hub.HubConfigLoad(f.ctx, p4bNode1)
	if err != nil || !r.Found {
		t.Fatalf("load: found %v, %v", r.Found, err)
	}
	if r.DNSZone != newZone || r.PrevZone != oldZone {
		t.Fatalf("zones: DNSZone %q PrevZone %q, want %q and %q", r.DNSZone, r.PrevZone, newZone, oldZone)
	}
	if !r.PrevUntil.Equal(until) {
		t.Fatalf("PrevUntil %v, want the instant %v", r.PrevUntil, until)
	}

	// The same read, at the clock the hub holds: both zones until the instant, the new one alone from it.
	now := until.Add(-time.Nanosecond)
	b := &hubctl.ConfigBuilder{Now: func() time.Time { return now }}
	if got, want := b.Zones(r), []string{newZone, oldZone}; !slices.Equal(got, want) {
		t.Errorf("a nanosecond before the end: %v, want %v", got, want)
	}
	now = until
	if got, want := b.Zones(r), []string{newZone}; !slices.Equal(got, want) {
		t.Errorf("at the end: %v, want %v", got, want)
	}

	// No window: the two columns are NULL, and the read says so as an empty zone and a zero time.
	if err := f.db.Exec(f.ctx, `UPDATE ctrlz.domain_settings SET prev_dns_zone = NULL, transition_until = NULL`); err != nil {
		t.Fatal(err)
	}
	r, err = hub.HubConfigLoad(f.ctx, p4bNode1)
	if err != nil || !r.Found {
		t.Fatalf("load without a window: found %v, %v", r.Found, err)
	}
	if r.DNSZone != newZone || r.PrevZone != "" || !r.PrevUntil.IsZero() {
		t.Fatalf("no window: DNSZone %q PrevZone %q PrevUntil %v, want %q, an empty zone and a zero time", r.DNSZone, r.PrevZone, r.PrevUntil, newZone)
	}
	now = until.Add(-time.Hour)
	if got, want := b.Zones(r), []string{newZone}; !slices.Equal(got, want) {
		t.Errorf("no window: %v, want %v", got, want)
	}
}
