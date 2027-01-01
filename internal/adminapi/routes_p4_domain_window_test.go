package adminapi

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"

	"github.com/Kup1ng/CtrlZ-Panel/api"
	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/session"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
)

// T-345: the length of the transition window of a domain change, and what a refused change leaves behind. The live zone legs
// (Plan D126, D144, D149, D153) sampled the window only at a few minutes around its ends, so these tests pin its length to the
// request and prove that a refusal writes nothing.

// domainState is everything a PUT /settings/domain may write, read back from the database.
type domainState struct {
	zone, prev         string
	until, changedAt   *time.Time
	audit, jobs        int
	queued, superseded int
	outbox             int
}

func (r *rig) domainState(t *testing.T) domainState {
	t.Helper()
	var s domainState
	r.env.Scan(t, `SELECT coalesce(dns_zone, ''), coalesce(prev_dns_zone, ''), transition_until, changed_at FROM ctrlz.domain_settings`,
		[]any{}, &s.zone, &s.prev, &s.until, &s.changedAt)
	s.audit = r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'settings.domain'`)
	s.jobs = r.count(t, `SELECT count(*) FROM ctrlz.admin_jobs WHERE kind = 'domain_change'`)
	s.queued = r.count(t, `SELECT count(*) FROM ctrlz.admin_jobs WHERE kind = 'domain_change' AND state = 'queued'`)
	s.superseded = r.count(t, `SELECT count(*) FROM ctrlz.admin_jobs WHERE kind = 'domain_change' AND progress @> '{"superseded": true}'`)
	s.outbox = r.count(t, `SELECT count(*) FROM ctrlz.policy_outbox`)
	return s
}

// sameTime compares two optional instants. Postgres keeps microseconds, so a value written from the test clock comes back
// truncated.
func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Sub(*b).Abs() < time.Millisecond
}

func (s domainState) equal(o domainState) bool {
	return s.zone == o.zone && s.prev == o.prev && sameTime(s.until, o.until) && sameTime(s.changedAt, o.changedAt) &&
		s.audit == o.audit && s.jobs == o.jobs && s.queued == o.queued && s.superseded == o.superseded && s.outbox == o.outbox
}

// TestDomainTransitionLengthIsDaysTimesTwentyFourHours drives a chain of zone changes, each with a length (1, 7, 90 and none,
// which is 30 by D31), and pins transition_until to the instant of the change plus that many whole days. The route reads
// the clock of the session manager, which the rig holds still, so the instant is known to the microsecond and no slack for the
// time the request takes is needed. A window counted in hours fails here. The "no length" step is answered by the schema
// default, which the boundary fills in before the handler reads the body; the route's own fallback is compared with it by
// TestDomainTransitionDefaultIsThirtyInTheSchemaAndTheRoute below.
func TestDomainTransitionLengthIsDaysTimesTwentyFourHours(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	b.put("/settings/domain", map[string]any{"dns_zone": "dns.alpha.ir"}).want(200, "")

	type view struct {
		DNSZone         string  `json:"dns_zone"`
		PrevDNSZone     string  `json:"prev_dns_zone"`
		TransitionUntil *string `json:"transition_until"`
	}
	zones := []string{"dns.alpha.ir", "dns.bravo.ir", "dns.charlie.ir", "dns.delta.ir", "dns.echo.ir"}
	steps := []struct {
		name string
		days *int // nil leaves the field out of the body
		want int
	}{
		{"one day, the shortest", ptrInt(1), 1},
		{"seven days", ptrInt(7), 7},
		{"ninety days, the longest", ptrInt(90), 90},
		{"no length: the default", nil, 30},
	}
	for i, st := range steps {
		old, next := zones[i], zones[i+1]
		body := map[string]any{"dns_zone": next}
		if st.days != nil {
			body["transition_days"] = *st.days
		}
		at := r.ck.now()
		var v view
		b.put("/settings/domain", body).want(200, "").json(&v)
		if v.DNSZone != next || v.PrevDNSZone != old || v.TransitionUntil == nil {
			t.Fatalf("%s: %+v", st.name, v)
		}
		s := r.domainState(t)
		want := at.Add(time.Duration(st.want) * 24 * time.Hour)
		if s.until == nil || s.until.Sub(want).Abs() >= time.Millisecond {
			t.Fatalf("%s: transition_until is %v, want %v (%d days after %v)", st.name, s.until, want, st.want, at)
		}
		if s.zone != next || s.prev != old {
			t.Fatalf("%s: stored zone %q previous %q", st.name, s.zone, s.prev)
		}
		// The answer shows the same end, to the second the wire carries.
		got, err := time.Parse(time.RFC3339Nano, *v.TransitionUntil)
		if err != nil || got.Sub(want).Abs() > time.Second {
			t.Fatalf("%s: the answer says %q, want %v (%v)", st.name, *v.TransitionUntil, want, err)
		}
		// A window ends only by its clock: end this one so the next change of zone is allowed.
		r.env.Exec(t, `UPDATE ctrlz.domain_settings SET transition_until = now() - interval '1 hour'`)
	}
}

func ptrInt(n int) *int { return &n }

// TestDomainTransitionLengthOutsideOneToNinetyWritesNothing: the schema bounds transition_days to 1..90, so the boundary
// refuses 0, 91 and a negative with 400 bad_request before the route's own range check (which answers 422 out_of_range and
// stays behind it as a second wall). Either way nothing is written, and 1 and 90 are accepted (the table above).
func TestDomainTransitionLengthOutsideOneToNinetyWritesNothing(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	b.put("/settings/domain", map[string]any{"dns_zone": "dns.alpha.ir"}).want(200, "")
	before := r.domainState(t)
	for _, days := range []int{0, -1, 91, 1000} {
		b.put("/settings/domain", map[string]any{"dns_zone": "dns.bravo.ir", "transition_days": days}).want(400, "bad_request")
		if after := r.domainState(t); !after.equal(before) {
			t.Fatalf("transition_days %d was refused but wrote: before %+v after %+v", days, before, after)
		}
	}
	// Not a number at all.
	b.put("/settings/domain", map[string]any{"dns_zone": "dns.bravo.ir", "transition_days": "7"}).want(400, "bad_request")
	b.put("/settings/domain", map[string]any{"dns_zone": "dns.bravo.ir", "transition_days": 7.5}).want(400, "bad_request")
	if after := r.domainState(t); !after.equal(before) {
		t.Fatalf("a malformed length was refused but wrote: before %+v after %+v", before, after)
	}
	// The same body with a length inside the range is taken, so the refusals above were about the length.
	b.put("/settings/domain", map[string]any{"dns_zone": "dns.bravo.ir", "transition_days": 1}).want(200, "")
	if s := r.domainState(t); s.zone != "dns.bravo.ir" || s.prev != "dns.alpha.ir" {
		t.Fatalf("a length of 1 was not accepted: %+v", s)
	}
}

// TestDomainChangeDuringTransitionWritesNothing: a change of zone while a window runs is 409 transition_active, whatever
// length it asks for, and the refusal leaves the zones, the end of the window, the audit log, the jobs and the outbox as they
// were. The earlier job is not superseded either: the supersede runs in the same transaction, and the refusal rolls it back.
func TestDomainChangeDuringTransitionWritesNothing(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	b.put("/settings/domain", map[string]any{"dns_zone": "dns.alpha.ir"}).want(200, "")
	b.put("/settings/domain", map[string]any{"dns_zone": "dns.bravo.ir", "transition_days": 5}).want(200, "")
	before := r.domainState(t)
	if before.until == nil || before.prev != "dns.alpha.ir" || before.queued != 1 {
		t.Fatalf("setup: %+v", before)
	}
	for name, body := range map[string]map[string]any{
		"a third zone":                {"dns_zone": "dns.charlie.ir"},
		"a third zone, a long window": {"dns_zone": "dns.charlie.ir", "transition_days": 90},
		"back to the old zone":        {"dns_zone": "dns.alpha.ir"},
	} {
		b.put("/settings/domain", body).want(409, "transition_active")
		if after := r.domainState(t); !after.equal(before) {
			t.Fatalf("%s: refused with 409 but wrote: before %+v after %+v", name, before, after)
		}
	}
}

// TestDomainRouteRangeCheckIsASecondWallBehindTheSchema calls the handler directly, past the schema that answers 400 first over
// HTTP, so the route's own range check is held by a test: a length of 0, -1, 91 or 1000 is 422 validation_failed with the field
// transition_days and the code out_of_range. The Server has no store, so a request that got past the check would reach the
// database and panic on the nil pointer (recovered below into a failure); reaching the answers is the proof that nothing was written.
func TestDomainRouteRangeCheckIsASecondWallBehindTheSchema(t *testing.T) {
	s := &Server{}
	// A request that gets past the range check reaches the nil store and panics. A panic would abort the whole test binary of the
	// package and hide every other result, so it becomes this test's failure.
	defer func() {
		if p := recover(); p != nil {
			t.Fatalf("a length outside 1..90 got past the route's range check (or the handler touched the store first): %v", p)
		}
	}()
	ctx := session.WithAdmin(context.Background(), session.AdminPrincipal{AdminID: uuid.New(), SessionID: uuid.New()})
	for _, days := range []int{0, -1, 91, 1000} {
		days := days
		_, err := s.PutDomainSettings(ctx, gen.PutDomainSettingsRequestObject{Body: &gen.PutDomainSettingsJSONRequestBody{DnsZone: "dns.bravo.ir", TransitionDays: &days}})
		var he *httpx.Error
		if !errors.As(err, &he) || he.Status != http.StatusUnprocessableEntity || he.Code != httpx.CodeValidationFailed ||
			len(he.Fields) != 1 || he.Fields[0].Name != "transition_days" || he.Fields[0].Code != "out_of_range" {
			t.Fatalf("transition_days %d: %v", days, err)
		}
	}
}

// TestDomainTransitionDefaultIsThirtyInTheSchemaAndTheRoute: a request with no length is 30 days (D31), and two places say so:
// the default of transition_days in the OpenAPI schema, which the boundary fills in over HTTP, and the route's own constant,
// which the pipeline never reaches but a direct caller does. The "no length" step of the table above pins the served
// behaviour; this one keeps the two sources from drifting apart. No database is read.
func TestDomainTransitionDefaultIsThirtyInTheSchemaAndTheRoute(t *testing.T) {
	var doc struct {
		Components struct {
			Schemas struct {
				DomainRequest struct {
					Properties struct {
						TransitionDays struct {
							Default int `yaml:"default"`
							Minimum int `yaml:"minimum"`
							Maximum int `yaml:"maximum"`
						} `yaml:"transition_days"`
					} `yaml:"properties"`
				} `yaml:"DomainRequest"`
			} `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(api.Admin(), &doc); err != nil {
		t.Fatal(err)
	}
	td := doc.Components.Schemas.DomainRequest.Properties.TransitionDays
	if td.Default != 30 || defaultTransitionDays != 30 {
		t.Fatalf("default transition_days: schema %d, route %d, want both 30", td.Default, defaultTransitionDays)
	}
	if td.Minimum != 1 || td.Maximum != 90 {
		t.Fatalf("schema range %d..%d, the route checks 1..90", td.Minimum, td.Maximum)
	}
}

// TestPutDomainNestedZoneIsRefusedAndWritesNothing (T-345, D2): a new dns_zone that lies below or above the live one is 422 domain_invalid
// with the field dns_zone, in both directions, and the refusal leaves the zones, the audit log, the jobs and the outbox as they were. A node
// takes the zone of a name by suffix, so two nested zones would leave the names of the inner one ambiguous and, in the reverse change, break
// the clients of the zone that is leaving. A disjoint change of the same shape is taken.
func TestPutDomainNestedZoneIsRefusedAndWritesNothing(t *testing.T) {
	for _, c := range []struct{ name, first, nested string }{
		{"below the live zone", "dns.alpha.ir", "dns.x.dns.alpha.ir"},
		{"above the live zone", "dns.x.dns.alpha.ir", "dns.alpha.ir"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			b, _ := r.admin(t)
			b.put("/settings/domain", map[string]any{"dns_zone": c.first}).want(200, "")
			before := r.domainState(t)
			for _, body := range []map[string]any{
				{"dns_zone": c.nested},
				{"dns_zone": c.nested, "transition_days": 90},
			} {
				resp := b.put("/settings/domain", body).want(422, "domain_invalid")
				var e struct {
					Fields []struct{ Name string } `json:"fields"`
				}
				resp.json(&e)
				if len(e.Fields) != 1 || e.Fields[0].Name != "dns_zone" {
					t.Fatalf("the refusal names %+v, want dns_zone", e.Fields)
				}
				if after := r.domainState(t); !after.equal(before) {
					t.Fatalf("a nested zone was refused but wrote: before %+v after %+v", before, after)
				}
			}
			// A zone outside the live one is taken, so the refusals above were about the nesting.
			b.put("/settings/domain", map[string]any{"dns_zone": "dns.bravo.ir"}).want(200, "")
			if s := r.domainState(t); s.zone != "dns.bravo.ir" || s.prev != c.first {
				t.Fatalf("a disjoint change was not taken: %+v", s)
			}
		})
	}
}
