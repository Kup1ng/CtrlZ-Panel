package importer

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// answerResolver answers each host as the test says: an address, nothing (NXDOMAIN or no address) or an error.
type answerResolver struct {
	alive map[string]bool
	fails map[string]bool
	asked []string
}

func (r *answerResolver) Lookup(_ context.Context, host string) ([]netip.Addr, error) {
	r.asked = append(r.asked, host)
	switch {
	case r.fails[host]:
		return nil, errors.New("timeout")
	case r.alive[host]:
		return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
	}
	return nil, nil
}

// TestCheckDomainsMakesADomainDeadAndAliveAgain is the states of 8.5 over one run: the first empty answer is remembered as unknown, the second a
// week later makes the domain dead, a dead one stays dead until it answers, a lookup that failed changes nothing, and a domain asked within 7
// days is not asked. Mutations, one each: dead on the first empty answer (a and c); never dead (b); a dead domain back to unknown (d); a dead
// domain that answers stays dead (e); a failed lookup read as empty (f); the 7 days not held (g); the wildcard asked with its star (h).
func TestCheckDomainsMakesADomainDeadAndAliveAgain(t *testing.T) {
	r := newRig(t, baseMap())
	res := &answerResolver{alive: map[string]bool{"e.example": true}, fails: map[string]bool{"f.example": true}}
	r.cat.cfg.Resolver = res
	ago := func(d time.Duration) *time.Time { at := r.db.now.Add(-d); return &at }
	day := 24 * time.Hour
	r.db.dueRows = []store.CatalogDomainCheck{
		{Pattern: "a.example", State: domUnknown},
		{Pattern: "b.example", State: domUnknown, CheckedAt: ago(7 * day)},
		{Pattern: "c.example", State: domAlive, CheckedAt: ago(30 * day)},
		{Pattern: "d.example", State: domDead, CheckedAt: ago(8 * day)},
		{Pattern: "e.example", State: domDead, CheckedAt: ago(8 * day)},
		{Pattern: "f.example", State: domUnknown, CheckedAt: ago(8 * day)},
		{Pattern: "g.example", State: domUnknown, CheckedAt: ago(7*day - time.Minute)},
		{Pattern: "*.h.example", State: domUnknown},
	}
	ran, err := r.cat.checkDomains(context.Background(), func() {})
	if err != nil || !ran {
		t.Fatalf("the run: %v %v", ran, err)
	}
	want := []string{"a.example=unknown", "b.example=dead", "c.example=unknown", "d.example=dead", "e.example=alive", "*.h.example=unknown"}
	if !slices.Equal(r.db.checkSets, want) {
		t.Errorf("written:\n %v\nwant\n %v", r.db.checkSets, want)
	}
	if slices.Contains(res.asked, "g.example") || !slices.Contains(res.asked, "h.example") {
		t.Errorf("asked %v", res.asked)
	}
}

// The six days between the two empty answers of 8.5, at their edge. A run asks a domain only after 7 days, so no run can show this bound.
// Mutations: a strict comparison (exactly six days stays unknown); a shorter or a dropped wait (six days less a second is dead).
func TestNextDeadStateWaitsSixDays(t *testing.T) {
	now := t0
	at := func(d time.Duration) *time.Time { v := now.Add(-d); return &v }
	for _, c := range []struct {
		name  string
		row   store.CatalogDomainCheck
		state string
	}{
		{"never asked", store.CatalogDomainCheck{State: domUnknown}, domUnknown},
		{"six days less a second", store.CatalogDomainCheck{State: domUnknown, CheckedAt: at(6*24*time.Hour - time.Second)}, domUnknown},
		{"six days", store.CatalogDomainCheck{State: domUnknown, CheckedAt: at(6 * 24 * time.Hour)}, domDead},
		{"alive long ago", store.CatalogDomainCheck{State: domAlive, CheckedAt: at(30 * 24 * time.Hour)}, domUnknown},
		{"dead already", store.CatalogDomainCheck{State: domDead, CheckedAt: at(time.Hour)}, domDead},
	} {
		if got := nextDeadState(c.row, now); got != c.state {
			t.Errorf("%s: %s, want %s", c.name, got, c.state)
		}
	}
}
