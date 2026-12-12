package importer

import (
	"context"
	"testing"
)

// D100: the first release is made from the base alone, with every remote source off or never fetched. If this breaks the catalogue cannot start on a
// fresh install that has not yet fetched anything.
func TestFirstReleaseIsBaseOnly(t *testing.T) {
	r := newRig(t, baseMap())
	r.step()

	cur := currentOf(r.db)
	if cur == 0 {
		t.Fatalf("no current version after a step; versions: %+v", r.db.versions)
	}
	if r.db.versions[cur].Trigger != TriggerSchedule {
		t.Errorf("trigger = %q", r.db.versions[cur].Trigger)
	}
	if len(r.db.tables[cur]) == 0 || len(r.db.files[cur]) == 0 {
		t.Errorf("version %d has %d tables, %d files", cur, len(r.db.tables[cur]), len(r.db.files[cur]))
	}
	if r.db.rewrites[cur] != 2 || r.db.common[cur] != 1 {
		t.Errorf("rewrites %d, common %d", r.db.rewrites[cur], r.db.common[cur])
	}
	for _, slug := range []string{"google", "gmail", "youtube", "digikala"} {
		if _, ok := r.db.services[slug]; !ok {
			t.Errorf("service %s was not written", slug)
		}
	}
	if len(r.db.domains) != 5 {
		t.Errorf("service domains = %d, want 5", len(r.db.domains))
	}
	// The base is accepted as a revision, so a later bundle compares against it.
	if acc := r.acceptedOf(sourceBase); acc == nil {
		t.Errorf("the base has no accepted revision")
	}
}

// A second step with nothing changed builds nothing and writes nothing: the release is by difference.
func TestSecondStepWritesNothing(t *testing.T) {
	r := newRig(t, baseMap())
	r.step()
	cur := currentOf(r.db)
	before := len(r.db.versions)
	writes := map[string]int{}
	for k, v := range r.db.writes {
		writes[k] = v
	}
	r.cat.lastHourly.Add(-2 * 3600 * 1e9)
	r.step()
	if len(r.db.versions) != before || currentOf(r.db) != cur {
		t.Fatalf("a second step built: %+v", r.db.versions)
	}
	for k, v := range r.db.writes {
		if v != writes[k] {
			t.Errorf("write %s grew from %d to %d", k, writes[k], v)
		}
	}
}

// Without a base directory and with no accepted base the build waits and says so: it does not invent a catalogue.
func TestNoBaseNoRelease(t *testing.T) {
	r := newRig(t, nil)
	r.step()
	if currentOf(r.db) != 0 {
		t.Fatalf("a version was released with no base")
	}
	_ = context.Background()
}

func currentOf(d *fakeDB) int64 {
	for v, row := range d.versions {
		if row.State == "current" {
			return v
		}
	}
	return 0
}
