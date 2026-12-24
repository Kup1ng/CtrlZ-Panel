package api

import (
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
)

// GET /analytics/status carries the account's daily ceiling of log rows and its cut days (P5 5.6): the Activity Log shows its notice
// from these. A and B hold different plans and different cut days, and each answer holds its own only.
//
// Mutations: the route that leaves log_rows out; a day sent as anything but the Unix time of the UTC day start; an answer built from the
// other tenant's Access; a `null` in place of an empty list of cuts, which the page iterates; every mark the reader holds sent, which is
// more than the 70 the document allows.
func TestAnalyticsStatusNamesTheCeilingAndTheCutDaysOfTheCallerOnly(t *testing.T) {
	r := newAnalyticsRig(t)
	A, B := r.f.env.A, r.f.env.B
	day := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	r.an.access[A.Tenant] = analytics.Access{RawDays: 7, AggMonths: 12, MaxRealtime: 1, IngestState: "ok", LogRowsPerDay: 60_000_000,
		LogCuts: []analytics.LogCut{{Day: day.Add(24 * time.Hour), Reason: analytics.CutPlan}, {Day: day, Reason: analytics.CutDisk}}}
	r.an.access[B.Tenant] = analytics.Access{RawDays: 7, AggMonths: 12, MaxRealtime: 1, IngestState: "ok", LogRowsPerDay: 0}

	type doc struct {
		LogRows *struct {
			Max  int `json:"max"`
			Cuts []struct {
				Day    int64  `json:"day"`
				Reason string `json:"reason"`
			} `json:"cuts"`
		} `json:"log_rows"`
	}
	var a, b doc
	r.a.get("/analytics/status").want(200, "").json(&a)
	r.b.get("/analytics/status").want(200, "").json(&b)
	if a.LogRows == nil || a.LogRows.Max != 60_000_000 || len(a.LogRows.Cuts) != 2 ||
		a.LogRows.Cuts[0].Day != day.Add(24*time.Hour).Unix() || a.LogRows.Cuts[0].Reason != "plan" ||
		a.LogRows.Cuts[1].Day != day.Unix() || a.LogRows.Cuts[1].Reason != "disk" {
		t.Errorf("log_rows of A: %+v", a.LogRows)
	}
	if b.LogRows == nil || b.LogRows.Max != 0 || b.LogRows.Cuts == nil || len(b.LogRows.Cuts) != 0 {
		t.Errorf("log_rows of B, whose plan keeps no log: %+v", b.LogRows)
	}

	// The reader holds 90 days of marks; the route lists the newest 70.
	var many []analytics.LogCut
	for i := range 182 {
		many = append(many, analytics.LogCut{Day: day.AddDate(0, 0, -i/2), Reason: analytics.CutPlan})
	}
	r.an.access[A.Tenant] = analytics.Access{RawDays: 7, AggMonths: 12, MaxRealtime: 1, IngestState: "ok", LogRowsPerDay: 1, LogCuts: many}
	var c doc
	r.a.get("/analytics/status").want(200, "").json(&c)
	if c.LogRows == nil || len(c.LogRows.Cuts) != 70 || c.LogRows.Cuts[0].Day != day.Unix() || c.LogRows.Cuts[69].Day != day.AddDate(0, 0, -34).Unix() {
		t.Errorf("log_rows of an account with 182 marks: %+v", c.LogRows)
	}
}
