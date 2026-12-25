package compiler

import (
	"bytes"
	"testing"
	"time"

	"github.com/google/uuid"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// D99: while no catalogue is current, a service or filter that is switched on acts on nothing, and the operator is told. The
// settings are still compiled and carried as before: nothing here changes an entry.

// catalogEnv is one tenant whose profile is used by an Endpoint and has one service and one filter, enabled as asked.
func catalogEnv(t *testing.T, service, filter bool) (*env, *TenantInput) {
	t.Helper()
	e := newEnv(t, nil)
	a := uid(1, 1)
	in := newTenantInput()
	in.profile(uid(2, 1), "a.example")
	in.endpoint(uid(3, 1), uid(2, 1))
	in.Maps.Services = map[string]uint32{"github": 7}
	in.Services = append(in.Services, store.ProfileService{ProfileID: uid(2, 1), ServiceRow: store.ServiceRow{Slug: "github", Enabled: service, Action: "block"}})
	in.Filters = append(in.Filters, store.ProfileFilter{ProfileID: uid(2, 1), FilterRow: store.FilterRow{FilterID: "malware", Enabled: filter}})
	e.m.tenants[a] = in
	e.m.mark(a, uuid.New())
	return e, in
}

func TestAServiceSwitchedOnWithNoCatalogueRaisesCatalogMissing(t *testing.T) {
	e, _ := catalogEnv(t, true, false)
	e.settle()
	if !e.m.hasAlert(ReasonCatalogMissing) {
		t.Fatal("no alert for a service switched on while no catalogue is current")
	}
	// Nothing is refused and nothing is added to the log: the entry is the one the tenant had without the alert, and it carries no
	// catalogue reference.
	n := e.m.seqs()
	if n == 0 {
		t.Fatal("the tenant was not compiled")
	}
	for i := 1; i <= n; i++ {
		if e.entry(i).Class == commonv1.EntryClass_ENTRY_CLASS_CATALOG || e.entry(i).Catalog != nil {
			t.Fatalf("entry %d carries a catalogue", i)
		}
	}
	e.settle()
	if e.m.seqs() != n {
		t.Fatal("the alert changed the log")
	}
}

func TestAFilterSwitchedOnWithNoCatalogueRaisesCatalogMissing(t *testing.T) {
	e, _ := catalogEnv(t, false, true)
	e.settle()
	if !e.m.hasAlert(ReasonCatalogMissing) {
		t.Fatal("no alert for a filter switched on while no catalogue is current")
	}
}

func TestCatalogMissingIsNotRaisedWhenNothingNeedsTheCatalogue(t *testing.T) {
	e, _ := catalogEnv(t, false, false)
	e.settle()
	if e.m.seqs() == 0 || e.m.hasAlert(ReasonCatalogMissing) {
		t.Fatalf("entries %d, alert %v: a setting that is off needs no catalogue", e.m.seqs(), e.m.hasAlert(ReasonCatalogMissing))
	}
	// A tenant with no service or filter row at all.
	e2 := newEnv(t, nil)
	in := newTenantInput()
	in.profile(uid(2, 1), "a.example")
	in.endpoint(uid(3, 1), uid(2, 1))
	e2.m.tenants[uid(1, 1)] = in
	e2.m.mark(uid(1, 1), uuid.New())
	e2.settle()
	if e2.m.seqs() == 0 || e2.m.hasAlert(ReasonCatalogMissing) {
		t.Fatal("an alert for a tenant with no service or filter")
	}
}

func TestCatalogMissingIsNotRaisedWithACurrentCatalogue(t *testing.T) {
	e, _ := catalogEnv(t, true, true)
	e.m.catalog = &store.CatalogVersionRow{Version: 1, Key: bytes.Repeat([]byte{4}, 16)}
	e.settle()
	if e.m.hasAlert(ReasonCatalogMissing) {
		t.Fatal("an alert although a catalogue is current")
	}
}

func TestCatalogMissingStopsWhenTheCatalogueArrivesOrTheSettingIsOff(t *testing.T) {
	e, in := catalogEnv(t, true, false)
	e.settle()
	if !e.m.hasAlert(ReasonCatalogMissing) {
		t.Fatal("no alert to start from")
	}
	count := func() (n int) {
		for _, a := range e.m.alerts {
			if a.Reason == ReasonCatalogMissing {
				n++
			}
		}
		return n
	}
	// The same fact is not written again inside AlertEvery, and is once it has passed while it still holds.
	before := count()
	e.settle()
	if count() != before {
		t.Fatal("the alert was written again inside AlertEvery")
	}
	e.clk.add(10 * time.Minute)
	e.settle()
	if count() != before+1 {
		t.Fatalf("the alert was written %d times after AlertEvery, want once", count()-before)
	}
	// The setting is switched off and the tenant is compiled again: no more.
	in.Services[0].Enabled = false
	e.m.mark(uid(1, 1), uuid.New())
	e.settle()
	at := count()
	e.clk.add(10 * time.Minute)
	e.settle()
	if count() != at {
		t.Fatal("still raised after the last setting was switched off")
	}
	// The setting is back and then the catalogue arrives: no more either.
	in.Services[0].Enabled = true
	e.m.mark(uid(1, 1), uuid.New())
	e.settle()
	e.clk.add(10 * time.Minute)
	e.m.catalog = &store.CatalogVersionRow{Version: 1, Key: bytes.Repeat([]byte{4}, 16)}
	at = count()
	e.settle()
	e.clk.add(10 * time.Minute)
	e.settle()
	if count() != at {
		t.Fatal("still raised after a catalogue became current")
	}
}

func TestCatalogMissingSeesAnyTenant(t *testing.T) {
	e, _ := catalogEnv(t, false, false)
	// A second tenant, with its own profile, is the only one that needs the catalogue.
	in := newTenantInput()
	in.profile(uid(2, 2), "b.example")
	in.endpoint(uid(3, 2), uid(2, 2))
	in.Maps.Services = map[string]uint32{"github": 7}
	in.Services = append(in.Services, store.ProfileService{ProfileID: uid(2, 2), ServiceRow: store.ServiceRow{Slug: "github", Enabled: true, Action: "block"}})
	e.m.tenants[uid(1, 2)] = in
	e.m.mark(uid(1, 2), uuid.New())
	e.settle()
	if !e.m.hasAlert(ReasonCatalogMissing) {
		t.Fatal("the alert is global: one tenant is enough")
	}
	for _, a := range e.m.alerts {
		if a.Reason == ReasonCatalogMissing && a.Tenant != uuid.Nil {
			t.Fatal("the alert names a tenant")
		}
	}
}

// What the compiler remembered about the tenants goes with the lease: another holder may have changed a setting meanwhile, and the
// first pass after the lease must not raise the alert from an entry the full pass has not yet checked.
func TestCatalogMissingMemoryIsForgottenWhenTheLeaseIsLost(t *testing.T) {
	e, in := catalogEnv(t, true, false)
	e.settle()
	if !e.m.hasAlert(ReasonCatalogMissing) {
		t.Fatal("no alert to start from")
	}
	count := func() (n int) {
		for _, a := range e.m.alerts {
			if a.Reason == ReasonCatalogMissing {
				n++
			}
		}
		return n
	}
	before := count()
	// The setting is switched off with no mark for this compiler (another holder had the lease), the lease is lost and taken again, and
	// the alert's window has passed, so a stale entry would be written at once.
	in.Services[0].Enabled = false
	e.c.drop()
	e.clk.add(10 * time.Minute)
	e.settle()
	if count() != before {
		t.Fatal("catalog_missing was raised from a memory older than the lease")
	}
}

// The alert is judged after a pass has compiled what waits for it: a tenant that has just switched its last service off is
// not counted from the memory of the compile before (CAT-r2-1).
func TestCatalogMissingIsNotRewrittenForAChangeThatIsStillInTheWindow(t *testing.T) {
	e, in := catalogEnv(t, true, false)
	e.settle()
	count := func() (n int) {
		for _, a := range e.m.alerts {
			if a.Reason == ReasonCatalogMissing {
				n++
			}
		}
		return n
	}
	if count() == 0 {
		t.Fatal("no alert to start from")
	}
	before := count()
	// AlertEvery has passed and the last service is switched off in the same moment: the first tick only takes the mark and
	// waits in the debounce window, and must not write the alert for a condition the database no longer has.
	e.clk.add(10 * time.Minute)
	in.Services[0].Enabled = false
	e.m.mark(uid(1, 1), uuid.New())
	e.tick(100 * time.Millisecond)
	if count() != before {
		t.Fatal("catalog_missing was written from the memory of the compile before the change")
	}
	e.settle()
	if count() != before {
		t.Fatal("catalog_missing was written after the last setting was switched off")
	}
}
