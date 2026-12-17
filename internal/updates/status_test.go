package updates

import (
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/closed"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

var t0 = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

func at(d time.Duration) *time.Time { t := t0.Add(d); return &t }

func TestBackoffIs15MinutesOneHourSixHoursThenTheInterval(t *testing.T) {
	iv := 24 * time.Hour
	for n, want := range map[int]time.Duration{1: 15 * time.Minute, 2: time.Hour, 3: 6 * time.Hour, 4: iv, 9: iv} {
		if got := backoff(n, iv); got != want {
			t.Errorf("backoff(%d) = %s, want %s", n, got, want)
		}
	}
}

func TestStateOfFollowsThePageOrder(t *testing.T) {
	spec, _ := specOf(ClassFilters) // stale after 7 days
	for _, c := range []struct {
		name string
		st   store.UpdateClass
		want string
	}{
		{"off beats everything", store.UpdateClass{Enabled: false, Failures: 5, LastOKAt: at(-100 * day)}, stateOff},
		{"past the age is stale even while failing", store.UpdateClass{Enabled: true, Failures: 5, LastOKAt: at(-8 * day)}, stateStale},
		{"exactly the age is not stale", store.UpdateClass{Enabled: true, LastOKAt: at(-7 * day)}, stateOK},
		{"failures in a row", store.UpdateClass{Enabled: true, Failures: 1, LastOKAt: at(-time.Hour)}, stateFailing},
		{"no success ever and no failure", store.UpdateClass{Enabled: true}, stateNever},
		{"no success ever and a failure", store.UpdateClass{Enabled: true, Failures: 2}, stateFailing},
		{"fresh", store.UpdateClass{Enabled: true, LastOKAt: at(-time.Hour)}, stateOK},
	} {
		if got := stateOf(spec, c.st, t0); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	xray, _ := specOf(ClassXray) // never stale (matrix 6.1)
	if got := stateOf(xray, store.UpdateClass{Enabled: true, LastOKAt: at(-1000 * day)}, t0); got != stateOK {
		t.Errorf("xray went %s: its row has no age", got)
	}
}

func TestApplyOutcome(t *testing.T) {
	spec, _ := specOf(ClassFilters)
	base := store.UpdateClass{Class: "filters", Enabled: true, Failures: 2, LastError: "unreachable", AvailableNote: "x"}

	got := applyOutcome(spec, base, outcome{code: CodeBadFile, scheduled: true}, t0)
	if got.Failures != 3 || got.LastError != "bad_file" || got.NextTryAt == nil || !got.NextTryAt.Equal(t0.Add(6*time.Hour)) || got.State != stateFailing {
		t.Errorf("third failure: %+v", got)
	}
	// An imported file that fails leaves the clock alone.
	if got := applyOutcome(spec, base, outcome{code: CodeBadFile}, t0); got.NextTryAt != nil {
		t.Errorf("an inbox failure moved the next try: %+v", got)
	}

	got = applyOutcome(spec, base, outcome{version: 7, scheduled: true}, t0)
	if got.Failures != 0 || got.LastError != "" || got.AvailableNote != "" || got.ActiveVersion == nil || *got.ActiveVersion != 7 ||
		got.LastOKAt == nil || !got.NextTryAt.Equal(t0.Add(day)) || got.State != stateOK {
		t.Errorf("success: %+v", got)
	}

	got = applyOutcome(spec, base, outcome{held: "licence"}, t0)
	if got.LastError != "held" || got.AvailableNote != "licence" || got.Failures != 0 || got.State != stateOK {
		t.Errorf("held is a success that waits for a person: %+v", got)
	}

	// A staged bundle clears the release that it is, by number or by tag, and not a newer one.
	with := store.UpdateClass{Class: "node", Enabled: true, AvailableVersion: "200"}
	nspec, _ := specOf(ClassNode)
	if got := applyOutcome(nspec, with, outcome{staged: 200}, t0); got.AvailableVersion != "" {
		t.Errorf("available stays after the same version was staged: %+v", got)
	}
	if got := applyOutcome(nspec, with, outcome{staged: 100}, t0); got.AvailableVersion != "200" {
		t.Errorf("an older staged version cleared a newer release: %+v", got)
	}
	tagged := store.UpdateClass{Class: "xray", Enabled: true, AvailableVersion: "v26.1"}
	xspec, _ := specOf(ClassXray)
	if got := applyOutcome(xspec, tagged, outcome{tag: "v26.1"}, t0); got.AvailableVersion != "" {
		t.Errorf("the tag that was staged is still available: %+v", got)
	}
	// A failure keeps what the class knew.
	if got := applyOutcome(nspec, with, outcome{code: CodeUnreachable}, t0); got.AvailableVersion != "200" {
		t.Errorf("a failure cleared the available release: %+v", got)
	}
}

func TestDueNeedsASourceAndTheSwitchAndTheClock(t *testing.T) {
	on := store.UpdateClass{Enabled: true, Online: true}
	if !due(on, t0) {
		t.Error("a class that never ran is due")
	}
	for name, st := range map[string]store.UpdateClass{
		"off":     {Enabled: false, Online: true},
		"offline": {Enabled: true, Online: false},
		"waiting": {Enabled: true, Online: true, NextTryAt: at(time.Minute)},
	} {
		if due(st, t0) {
			t.Errorf("%s class is due", name)
		}
	}
	if !due(store.UpdateClass{Enabled: true, Online: true, NextTryAt: at(0)}, t0) {
		t.Error("a class whose time came is not due")
	}
}

func TestWantFailedIsThreeInARowOrADayOfThem(t *testing.T) {
	on := func(n int) store.UpdateClass { return store.UpdateClass{Enabled: true, Failures: n} }
	for _, c := range []struct {
		name  string
		st    store.UpdateClass
		since time.Time
		want  bool
	}{
		{"none", on(0), t0.Add(-48 * time.Hour), false},
		{"two within a day", on(2), t0.Add(-2 * time.Hour), false},
		{"three", on(3), t0, true},
		{"one for a day", on(1), t0.Add(-24 * time.Hour), true},
		{"unknown start, two", on(2), time.Time{}, false},
		{"off", store.UpdateClass{Enabled: false, Failures: 9}, t0, false},
	} {
		if got := wantFailed(c.st, c.since, t0); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// An alert's params are shown to an admin, so they carry closed values only.
func TestAlertParamsAreClosed(t *testing.T) {
	if _, err := closed.NewParams(codeParams{Class: ClassFilters, Version: 3, Code: CodeSignature}); err != nil {
		t.Fatalf("a valid alert is refused: %v", err)
	}
	if _, err := closed.NewParams(codeParams{Class: ClassFilters, Code: "free text from a source"}); err == nil {
		t.Fatal("a code that is not on the list of 6.6 was accepted in an alert")
	}
	if _, err := closed.NewParams(alertParams{Class: "not-a-class"}); err == nil {
		t.Fatal("a class that is not one of the ten was accepted in an alert")
	}
	if closed.NewKey(ClassGeoIP).String() != "geoip" || closed.NewKey(Class("x")).String() != "" {
		t.Fatal("the alert key does not follow the class set")
	}
}

func TestKindNamesRoundTrip(t *testing.T) {
	for _, c := range Classes() {
		s, _ := specOf(c)
		if s.Kind == 0 {
			continue
		}
		back, ok := KindByName(KindName(s.Kind))
		if !ok || back != s.Kind {
			t.Errorf("%s: %v %v", c, back, ok)
		}
		if got, ok := ClassOfKind(s.Kind); !ok || got != c {
			t.Errorf("kind of %s belongs to %s", c, got)
		}
	}
	for _, name := range []string{"certs", "images"} {
		k, ok := KindByName(name)
		if !ok {
			t.Fatalf("%s is a kind", name)
		}
		if _, in := ClassOfKind(k); in || !refusedOnImport(k) {
			t.Errorf("%s must belong to no class and be refused", name)
		}
	}
}
