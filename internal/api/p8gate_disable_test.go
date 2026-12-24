package api

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// P8 gate fix T-401-screens-1: `disabled_until` is reported only while the pause is still on. Nothing clears the column when a timed
// Disable runs out, so every screen that reads the field as "disabled" would say so for good.

// TestProfileOutReportsOnlyAPauseThatIsStillOn needs no container. Report the stored value as it is and the past and the present cases
// fail; judge it with !Before instead of After and the present case fails; drop the field altogether and the future case fails.
func TestProfileOutReportsOnlyAPauseThatIsStillOn(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	s := &Server{now: func() time.Time { return now }}
	for _, c := range []struct {
		name  string
		until *time.Time
		on    bool
	}{
		{"never disabled", nil, false},
		{"ran out yesterday", pauseEnd(now.Add(-24 * time.Hour)), false},
		{"ends now", pauseEnd(now), false},
		{"still on", pauseEnd(now.Add(time.Second)), true},
	} {
		out, err := s.profileOut(store.Profile{ID: uuid.New(), Name: "Home", Kind: "custom", DisabledUntil: c.until}, store.ProfileCounts{}, store.OptionsRow{}, nil, nil, store.ProfileProblem{})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		switch {
		case !c.on && out.DisabledUntil != nil:
			t.Errorf("%s: disabled_until is %v, want it absent", c.name, *out.DisabledUntil)
		case c.on && (out.DisabledUntil == nil || !out.DisabledUntil.Equal(*c.until)):
			t.Errorf("%s: disabled_until is %v, want %v", c.name, out.DisabledUntil, *c.until)
		}
	}
}

func pauseEnd(t time.Time) *time.Time { return &t }

// TestAPauseThatRanOutLeavesTheProfileAndTheList goes through both reads over Postgres. Build either response around the row's own
// value instead of profileOut's and that read still carries the field after the clock has passed the end.
func TestAPauseThatRanOutLeavesTheProfileAndTheList(t *testing.T) {
	f := newFrig(t, frigOpts{})
	a := f.makeSession(f.env.A.Tenant, f.env.A.User)
	p := a.mustProfile("Paused", "custom")
	a.do("PUT", "/profiles/"+p.ID.String()+"/disabled", map[string]any{"for": "5m"}).want(200, "")

	type row struct {
		ID            uuid.UUID  `json:"id"`
		DisabledUntil *time.Time `json:"disabled_until"`
	}
	read := func() (one, listed row) {
		a.get("/profiles/"+p.ID.String()).want(200, "").json(&one)
		var page struct {
			Items []row `json:"items"`
		}
		a.get("/profiles").want(200, "").json(&page)
		for _, r := range page.Items {
			if r.ID == p.ID {
				return one, r
			}
		}
		t.Fatal("the profile is not on the list")
		return one, listed
	}
	if one, listed := read(); one.DisabledUntil == nil || listed.DisabledUntil == nil {
		t.Fatalf("while the pause is on: profile %v, list %v, want both", one.DisabledUntil, listed.DisabledUntil)
	}
	f.ck.add(6 * time.Minute)
	if one, listed := read(); one.DisabledUntil != nil || listed.DisabledUntil != nil {
		t.Errorf("after the pause ran out: profile %v, list %v, want neither", one.DisabledUntil, listed.DisabledUntil)
	}
}
