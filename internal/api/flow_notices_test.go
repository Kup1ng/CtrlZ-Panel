package api

import (
	"strings"
	"testing"
)

// The tenant half of package B5 (p7-admin-ops 8.1, 8.2, 8.3): the own feedback list, the new fields of an announcement, and the maintenance
// banner of the analytics status.

func TestListFeedbackIsTheTenantsOwnAndPaged(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	a, b := f.makeSession(A.Tenant, A.User), f.makeSession(B.Tenant, B.User)
	f.env.Exec(t, `DELETE FROM ctrlz.feedback_items`)
	for i := 0; i < 3; i++ {
		f.env.Exec(t, `INSERT INTO ctrlz.feedback_items (tenant_id, kind, body, context, created_at) VALUES ($1, 'feature', $2, '{"domain":"secret.example"}'::jsonb, now() - make_interval(mins => $3))`,
			A.Tenant, "A message", i)
	}
	f.env.Exec(t, `INSERT INTO ctrlz.feedback_items (tenant_id, kind, body, status, admin_reply, replied_at) VALUES ($1, 'contact', 'B message', 'replied', 'B answer', now())`, B.Tenant)

	type item struct {
		ID         string  `json:"id"`
		Kind       string  `json:"kind"`
		Status     string  `json:"status"`
		Body       string  `json:"body"`
		AdminReply *string `json:"admin_reply"`
	}
	var pa, pb struct {
		Items []item  `json:"items"`
		Next  *string `json:"next_cursor"`
	}
	a.get("/feedback?limit=2").want(200, "").json(&pa)
	if len(pa.Items) != 2 || pa.Next == nil {
		t.Fatalf("first page = %+v", pa)
	}
	var more struct {
		Items []item `json:"items"`
	}
	res := a.get("/feedback?limit=2&cursor="+*pa.Next).want(200, "")
	res.json(&more)
	if len(more.Items) != 1 || more.Items[0].ID == pa.Items[0].ID || more.Items[0].ID == pa.Items[1].ID {
		t.Fatalf("second page = %+v", more)
	}
	// Newest first, only A's rows, and never the context the tenant sent.
	for _, it := range append(pa.Items, more.Items...) {
		if it.Body != "A message" || it.Status != "new" {
			t.Fatalf("A reads %+v", it)
		}
	}
	if strings.Contains(string(res.Body), "secret.example") {
		t.Fatalf("the list carries the context")
	}
	b.get("/feedback").want(200, "").json(&pb)
	if len(pb.Items) != 1 || pb.Items[0].Body != "B message" || pb.Items[0].AdminReply == nil || *pb.Items[0].AdminReply != "B answer" || pb.Items[0].Status != "replied" {
		t.Fatalf("B reads %+v", pb)
	}
	// A cursor made for B is not A's: 400, and nothing of B's rows comes back.
	b.get("/feedback?limit=1").want(200, "").json(&pb)
	f.env.Exec(t, `INSERT INTO ctrlz.feedback_items (tenant_id, kind, body) VALUES ($1, 'contact', 'B again')`, B.Tenant)
	b.get("/feedback?limit=1").want(200, "").json(&pb)
	if pb.Next == nil {
		t.Fatalf("B has two rows and no next page")
	}
	a.get("/feedback?cursor="+*pb.Next).want(400, "bad_request")
}

func TestAnnouncementsCarryTheP7Fields(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A := f.env.A
	a := f.makeSession(A.Tenant, A.User)
	f.env.Exec(t, `DELETE FROM ctrlz.announcements`)
	f.env.Exec(t, `INSERT INTO ctrlz.announcements (audience, body) VALUES ('all', 'old one')`)
	f.env.Exec(t, `INSERT INTO ctrlz.announcements (audience, body, title, title_en, body_en, severity, banner, starts_at) VALUES ('all', 'new one', 'Title', 'Title en', 'Body en', 'warning', false, now() - interval '1 minute')`)
	f.env.Exec(t, `INSERT INTO ctrlz.announcements (audience, body, starts_at, cancelled_at) VALUES ('all', 'cancelled one', now() - interval '1 minute', now())`)
	var page struct {
		Items []struct {
			Body     string  `json:"body"`
			Title    *string `json:"title"`
			TitleEn  *string `json:"title_en"`
			BodyEn   *string `json:"body_en"`
			Severity *string `json:"severity"`
			Banner   *bool   `json:"banner"`
		} `json:"items"`
	}
	a.get("/announcements").want(200, "").json(&page)
	seen := 0
	for _, it := range page.Items {
		switch it.Body {
		case "old one":
			seen++
			if it.Title != nil || it.TitleEn != nil || it.BodyEn != nil || it.Severity == nil || *it.Severity != "info" || it.Banner == nil || !*it.Banner {
				t.Errorf("an announcement without the new fields = %+v", it)
			}
		case "new one":
			seen++
			if it.Title == nil || *it.Title != "Title" || it.TitleEn == nil || *it.TitleEn != "Title en" || it.BodyEn == nil || *it.BodyEn != "Body en" ||
				it.Severity == nil || *it.Severity != "warning" || it.Banner == nil || *it.Banner {
				t.Errorf("an announcement with the new fields = %+v", it)
			}
		case "cancelled one":
			t.Errorf("a cancelled announcement is delivered")
		}
	}
	if seen != 2 {
		t.Fatalf("saw %d of 2 announcements: %+v", seen, page.Items)
	}
}

func TestStatusCarriesTheMaintenanceBanner(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A := f.env.A
	a := f.makeSession(A.Tenant, A.User)
	type status struct {
		Maintenance *struct {
			Text  string  `json:"text"`
			Until *string `json:"until"`
		} `json:"maintenance"`
	}
	read := func() status {
		var st status
		a.get("/analytics/status").want(200, "").json(&st)
		return st
	}
	set := func(sql string) { f.env.Exec(t, sql) }

	set(`UPDATE ctrlz.maintenance_settings SET analytics = false, text_fa = 'متن', text_en = 'text', until_at = now() + interval '1 day'`)
	if st := read(); st.Maintenance != nil {
		t.Fatalf("a banner that is off shows %+v", st.Maintenance)
	}
	set(`UPDATE ctrlz.maintenance_settings SET analytics = true`)
	st := read()
	if st.Maintenance == nil || st.Maintenance.Text != "متن" || st.Maintenance.Until == nil {
		t.Fatalf("on, Persian user = %+v", st.Maintenance)
	}
	// The user's own language decides the text.
	f.env.Exec(t, `UPDATE ctrlz.users SET locale = 'en' WHERE id = $1`, A.User)
	if st := read(); st.Maintenance == nil || st.Maintenance.Text != "text" {
		t.Fatalf("on, English user = %+v", st.Maintenance)
	}
	// With the user's language empty the other text shows.
	set(`UPDATE ctrlz.maintenance_settings SET text_en = NULL`)
	if st := read(); st.Maintenance == nil || st.Maintenance.Text != "متن" {
		t.Fatalf("English empty = %+v", st.Maintenance)
	}
	// After its end the banner is off whatever the row says.
	set(`UPDATE ctrlz.maintenance_settings SET until_at = now() - interval '1 minute'`)
	if st := read(); st.Maintenance != nil {
		t.Fatalf("an ended banner shows %+v", st.Maintenance)
	}
}

// The banner is only text. When its read fails, the pipeline state that the Statistics, Activity Log and Domain Test pages poll must still be
// answered, without the banner (P7B5-r1-3).
func TestStatusSurvivesAFailedBannerRead(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A := f.env.A
	a := f.makeSession(A.Tenant, A.User)
	f.env.Exec(t, `UPDATE ctrlz.maintenance_settings SET analytics = true, text_fa = 'متن', text_en = 'text', until_at = now() + interval '1 day'`)
	var st struct {
		Maintenance *struct{ Text string } `json:"maintenance"`
	}
	a.get("/analytics/status").want(200, "").json(&st)
	if st.Maintenance == nil {
		t.Fatalf("the banner is not read with the table readable")
	}
	// Taking the table from the tenant role makes the read fail the way a saturated pool or a broken table would, which the route must not pass on.
	f.env.Exec(t, `REVOKE ALL ON ctrlz.maintenance_settings FROM ctrlz_tenant`)
	st.Maintenance = nil
	a.get("/analytics/status").want(200, "").json(&st)
	if st.Maintenance != nil {
		t.Fatalf("a banner that could not be read shows %+v", st.Maintenance)
	}
}
