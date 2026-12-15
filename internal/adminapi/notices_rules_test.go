package adminapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

var ruleNow = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

func hasField(bad []string, want string) bool {
	for _, b := range bad {
		if b == want {
			return true
		}
	}
	return false
}

func shape(audience string, plan, tenant *uuid.UUID, starts time.Time, ends *time.Time) []string {
	var out []string
	for _, f := range announcementShape(audience, plan, tenant, starts, ends, ruleNow) {
		out = append(out, f.Name+":"+f.Code)
	}
	return out
}

func TestAnnouncementShapeAudienceGoesWithItsId(t *testing.T) {
	id := uuid.New()
	cases := []struct {
		name             string
		audience         string
		plan, tenant     *uuid.UUID
		wantField        string
		wantNoFieldError bool
	}{
		{"all alone", "all", nil, nil, "", true},
		{"all with a plan", "all", &id, nil, "plan_id:not_applicable", false},
		{"all with a tenant", "all", nil, &id, "tenant_id:not_applicable", false},
		{"plan without id", "plan", nil, nil, "plan_id:required", false},
		{"plan with a tenant", "plan", &id, &id, "tenant_id:not_applicable", false},
		{"tenant without id", "tenant", nil, nil, "tenant_id:required", false},
		{"tenant with a plan", "tenant", &id, &id, "plan_id:not_applicable", false},
		{"plan ok", "plan", &id, nil, "", true},
		{"tenant ok", "tenant", nil, &id, "", true},
		{"unknown", "everyone", nil, nil, "audience:invalid", false},
	}
	for _, c := range cases {
		got := shape(c.audience, c.plan, c.tenant, ruleNow, nil)
		if c.wantNoFieldError && len(got) != 0 {
			t.Errorf("%s: %v", c.name, got)
		}
		if !c.wantNoFieldError && !hasField(got, c.wantField) {
			t.Errorf("%s: %v lacks %s", c.name, got, c.wantField)
		}
	}
}

func TestAnnouncementShapeWindow(t *testing.T) {
	past := ruleNow.Add(-startSlack - time.Second)
	if got := shape("all", nil, nil, past, nil); !hasField(got, "starts_at:in_the_past") {
		t.Errorf("start past the slack: %v", got)
	}
	// "Start now" sent a moment ago is still now.
	if got := shape("all", nil, nil, ruleNow.Add(-time.Minute), nil); len(got) != 0 {
		t.Errorf("start a minute ago: %v", got)
	}
	if got := shape("all", nil, nil, ruleNow.AddDate(1, 0, 1), nil); !hasField(got, "starts_at:too_far") {
		t.Errorf("start over a year ahead: %v", got)
	}
	if got := shape("all", nil, nil, ruleNow.AddDate(1, 0, 0), nil); len(got) != 0 {
		t.Errorf("start exactly a year ahead: %v", got)
	}
	start := ruleNow.Add(time.Hour)
	before := start
	if got := shape("all", nil, nil, start, &before); !hasField(got, "ends_at:before_start") {
		t.Errorf("end equal to start: %v", got)
	}
	gone := ruleNow.Add(-time.Minute)
	if got := shape("all", nil, nil, ruleNow.Add(-5*time.Minute), &gone); !hasField(got, "ends_at:in_the_past") {
		t.Errorf("end already past: %v", got)
	}
}

func TestAnnouncementChangeAfterStart(t *testing.T) {
	plan := uuid.New()
	starts := ruleNow.Add(-time.Hour)
	cur := store.AdminAnnouncement{Audience: "plan", PlanID: &plan, Severity: "info", Banner: true, StartsAt: starts.Add(123 * time.Nanosecond)}
	same := store.AnnouncementWrite{Audience: "plan", PlanID: &plan, Severity: "info", Banner: true, StartsAt: starts}
	if ok, bad := announcementChange(cur, same, ruleNow); !ok || len(bad) != 0 {
		t.Fatalf("texts only: %v %v", ok, bad)
	}
	for name, mut := range map[string]func(*store.AnnouncementWrite){
		"audience": func(w *store.AnnouncementWrite) { w.Audience = "all"; w.PlanID = nil },
		"plan":     func(w *store.AnnouncementWrite) { o := uuid.New(); w.PlanID = &o },
		"severity": func(w *store.AnnouncementWrite) { w.Severity = "warning" },
		"banner":   func(w *store.AnnouncementWrite) { w.Banner = false },
		"start":    func(w *store.AnnouncementWrite) { w.StartsAt = starts.Add(time.Second) },
	} {
		w := same
		mut(&w)
		if ok, _ := announcementChange(cur, w, ruleNow); ok {
			t.Errorf("a change of the %s after the start was allowed", name)
		}
	}
	past := ruleNow.Add(-time.Minute)
	w := same
	w.EndsAt = &past
	if ok, bad := announcementChange(cur, w, ruleNow); !ok || len(bad) == 0 {
		t.Errorf("an end in the past: %v %v", ok, bad)
	}
	later := ruleNow.Add(time.Hour)
	w.EndsAt = &later
	if ok, bad := announcementChange(cur, w, ruleNow); !ok || len(bad) != 0 {
		t.Errorf("an end ahead: %v %v", ok, bad)
	}
}

func TestMaintenanceShape(t *testing.T) {
	week := ruleNow.Add(maintenanceMaxAhead)
	over := week.Add(time.Second)
	back := ruleNow.Add(-time.Second)
	if _, bad := maintenanceShape(true, "", "", nil, ruleNow); len(bad) == 0 {
		t.Error("on with no text")
	}
	if end, bad := maintenanceShape(true, "x", "", nil, ruleNow); len(bad) != 0 || end == nil || !end.Equal(week) {
		t.Errorf("on with no end: %v %v", end, bad)
	}
	// The banner's limit is its own code: the shared too_far reads "a year ahead", which is the limit of an announcement's start.
	if _, bad := maintenanceShape(true, "x", "", &over, ruleNow); len(bad) != 1 || bad[0].Name != "until" || bad[0].Code != "too_far_week" {
		t.Errorf("end over 7 days: %v", bad)
	}
	if _, bad := maintenanceShape(false, "x", "", &over, ruleNow); len(bad) == 0 {
		t.Error("an end over 7 days is refused with the switch off too")
	}
	if _, bad := maintenanceShape(true, "x", "", &back, ruleNow); len(bad) == 0 {
		t.Error("on with an end that is past")
	}
	if end, bad := maintenanceShape(false, "x", "", nil, ruleNow); len(bad) != 0 || end != nil {
		t.Errorf("off keeps no end: %v %v", end, bad)
	}
}

func TestMaintenanceActive(t *testing.T) {
	ahead, back := ruleNow.Add(time.Hour), ruleNow.Add(-time.Hour)
	for _, c := range []struct {
		m    store.Maintenance
		want bool
	}{
		{store.Maintenance{Analytics: true, Until: &ahead}, true},
		{store.Maintenance{Analytics: true, Until: &back}, false},
		{store.Maintenance{Analytics: true, Until: &ruleNow}, false},
		{store.Maintenance{Analytics: false, Until: &ahead}, false},
		{store.Maintenance{Analytics: true}, true},
	} {
		if got := maintenanceActive(c.m, ruleNow); got != c.want {
			t.Errorf("%+v active = %v", c.m, got)
		}
	}
}

// TestFeedbackMoveTable is the table of 8.2: new to read; new, read and replied to closed; closed to read; nothing leads to replied.
func TestFeedbackMoveTable(t *testing.T) {
	allowed := map[[2]string]bool{
		{fbNew, fbRead}: true, {fbClosed, fbRead}: true,
		{fbNew, fbClosed}: true, {fbRead, fbClosed}: true, {fbReplied, fbClosed}: true,
	}
	for _, from := range []string{fbNew, fbRead, fbReplied, fbClosed} {
		for _, to := range []string{fbNew, fbRead, fbReplied, fbClosed} {
			if got := feedbackMoveAllowed(from, to); got != allowed[[2]string{from, to}] {
				t.Errorf("%s -> %s = %v", from, to, got)
			}
		}
	}
}

func TestFeedbackContextRenamesDomain(t *testing.T) {
	out := feedbackContextOut([]byte(`{"domain":"example.com","action":"block","stage":2}`))
	if out == nil || out.ReportedDomain == nil || *out.ReportedDomain != "example.com" {
		t.Fatalf("context = %+v", out)
	}
	b, _ := json.Marshal(out)
	var m map[string]json.RawMessage
	_ = json.Unmarshal(b, &m)
	if _, has := m["domain"]; has {
		t.Fatalf("the admin context has a key domain: %s", b)
	}
	for _, empty := range []string{``, `{}`, `null`, `[1]`, `not json`} {
		if got := feedbackContextOut([]byte(empty)); got != nil {
			t.Errorf("%q gave %+v", empty, got)
		}
	}
}

func TestNormalizeNewlines(t *testing.T) {
	if got := normalizeNewlines("a\r\nb\rc\nd"); got != "a\nb\nc\nd" {
		t.Fatalf("got %q", got)
	}
}

// TestFeedbackCursorFitsTheCursorParameter: the cursor the inbox hands out comes back in the same parameter, which the schema bounds to 128
// characters. The far end of the accepted range (the column holds microseconds) must fit and decode to the same key.
func TestFeedbackCursorFitsTheCursorParameter(t *testing.T) {
	at := time.UnixMicro(cursorMaxMicro).UTC()
	tenant, id := uuid.New(), uuid.New()
	c := encodeKey(strconv.FormatInt(at.UnixMicro(), 10), tenant.String(), id.String())
	if len(c) > 128 {
		t.Fatalf("the cursor is %d characters, the parameter allows 128", len(c))
	}
	k, err := feedbackCursor(&c)
	if err != nil || k == nil || !k.At.Equal(at) || k.Tenant != tenant || k.ID != id {
		t.Fatalf("round trip = %+v, %v", k, err)
	}
}

// TestFeedbackCursorRefusesATimeOutsideItsRange: a count Postgres cannot store as a timestamptz is 400 bad_request here, not a 500 from
// the statement (P7B5-r3-1). The two ends are in, the first count past each is out, and so are the extremes of int64 and a non-number.
func TestFeedbackCursorRefusesATimeOutsideItsRange(t *testing.T) {
	tenant, id := uuid.New().String(), uuid.New().String()
	for micros, ok := range map[string]bool{
		strconv.FormatInt(cursorMinMicro, 10):   true,
		strconv.FormatInt(cursorMaxMicro, 10):   true,
		strconv.FormatInt(cursorMinMicro-1, 10): false,
		strconv.FormatInt(cursorMaxMicro+1, 10): false,
		"9223372036854775807":                   false,
		"-9223372036854775808":                  false,
		"-1":                                    false,
		"9223372036854775808":                   false,
		"x":                                     false,
	} {
		c := encodeKey(micros, tenant, id)
		k, err := feedbackCursor(&c)
		if ok && (err != nil || k == nil) {
			t.Errorf("%s was refused: %v", micros, err)
		}
		if !ok && (err == nil || k != nil) {
			t.Errorf("%s was accepted: %+v", micros, k)
		}
		if !ok && err != nil {
			var pe *httpx.Error
			if !errors.As(err, &pe) || pe.Status != http.StatusBadRequest {
				t.Errorf("%s gave %v, want 400", micros, err)
			}
		}
	}
}
