package adminapi

import (
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// These tests run under -short: the routes of p6-ops 10.1 over a fake store (see opsRig). Each refusal also asserts that nothing moved.

func TestOpsListUpdatesGivesTheTenClassesAndTheirPathTexts(t *testing.T) {
	r := newOpsRig(t)
	r.f.classes[0].LastError, r.f.classes[0].AvailableNote = "held", "waiting for approval"
	at := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	// The class os reads its age from the os_debs row, and a class with no active row has none (O13-r1-5).
	r.f.bundles = append(r.f.bundles, store.Bundle{ID: uuid.New(), Kind: "os_debs", Version: 3, State: "active", ActivatedAt: &at})
	var v gen.UpdatesView
	r.get("/updates").want(200, "").into(&v)
	if len(v.Items) != 10 {
		t.Fatalf("%d classes, want 10", len(v.Items))
	}
	paths := map[gen.UpdateClassName]gen.UpdateRowPath{}
	for _, it := range v.Items {
		paths[it.Class] = it.Path
	}
	want := map[gen.UpdateClassName]gen.UpdateRowPath{
		"filters": gen.UpdateRowPathSourceFiles, "services": gen.UpdateRowPathSourceFiles, "geoip": gen.UpdateRowPathSourceFiles,
		"dnsroot": gen.UpdateRowPathRootZone, "xray": gen.UpdateRowPathBundle, "unbound": gen.UpdateRowPathBundle, "node": gen.UpdateRowPathBundle,
		"os": gen.UpdateRowPathServerBundle, "panel": gen.UpdateRowPathServerBundle, "certificate": gen.UpdateRowPathCertificateUpload,
	}
	for c, p := range want {
		if paths[c] != p {
			t.Errorf("path of %s = %q, want %q", c, paths[c], p)
		}
	}
	for _, it := range v.Items {
		if (it.Class == "os") != (it.ActivatedAt != nil) {
			t.Errorf("activated_at of %s = %v", it.Class, it.ActivatedAt)
		}
	}
	if v.Items[0].HeldReason == nil || *v.Items[0].HeldReason != "waiting for approval" {
		t.Errorf("held_reason = %v", v.Items[0].HeldReason)
	}
}

func TestOpsSetUpdateEnabledWritesOnAChangeAndRefusesTheCertificateClass(t *testing.T) {
	r := newOpsRig(t)
	r.put("/updates/certificate", gen.UpdateEnabledRequest{Enabled: false}).want(409, "class_fixed")
	r.put("/updates/nosuchclass", gen.UpdateEnabledRequest{Enabled: false}).want(404, "not_found")
	if len(r.f.audits) != 0 {
		t.Fatalf("a refusal wrote %v", r.auditActions())
	}
	var row gen.UpdateRow
	r.put("/updates/filters", gen.UpdateEnabledRequest{Enabled: false}).want(200, "").into(&row)
	if row.Enabled || r.f.classes[0].Enabled {
		t.Fatal("the switch did not move")
	}
	r.put("/updates/filters", gen.UpdateEnabledRequest{Enabled: false}).want(200, "")
	if got := r.auditActions(); len(got) != 1 || got[0] != "update.class" {
		t.Fatalf("audit = %v, want one update.class (a repeat writes none)", got)
	}
}

func TestOpsFetchUpdateQueuesARowForAnOnlineClassOnly(t *testing.T) {
	r := newOpsRig(t)
	r.post("/updates/certificate:fetch", nil).want(409, "class_offline_only")
	r.post("/updates/xray:fetch", nil).want(409, "class_offline_only")
	r.post("/updates/nosuchclass:fetch", nil).want(404, "not_found")
	if len(r.f.requests) != 0 {
		t.Fatal("a refusal queued a request")
	}
	var acc gen.BundleRequestAccepted
	r.post("/updates/filters:fetch", nil).want(202, "").into(&acc)
	if len(r.f.requests) != 1 || r.f.requests[0].Action != "fetch" || r.f.requests[0].Class != "filters" || r.f.requests[0].ID != acc.Id || r.f.requests[0].CreatedBy != r.admin {
		t.Fatalf("request = %+v", r.f.requests)
	}
	if got := r.auditActions(); len(got) != 1 || got[0] != "update.class" {
		t.Fatalf("audit = %v", got)
	}
}

func addBundle(r *opsRig, kind string, version int64, state string, min *int64) store.Bundle {
	b := store.Bundle{ID: uuid.New(), Kind: kind, Version: version, State: state, MinVersion: min, Origin: "upload", Signer: "offline"}
	r.f.bundles = append(r.f.bundles, b)
	return b
}

func TestOpsListBundlesFiltersByKind(t *testing.T) {
	r := newOpsRig(t)
	addBundle(r, "geoip", 5, "active", nil)
	addBundle(r, "node", 7, "staged", nil)
	var page gen.BundlePage
	r.get("/bundles?kind=node").want(200, "").into(&page)
	if len(page.Items) != 1 || page.Items[0].Kind != "node" {
		t.Fatalf("items = %+v", page.Items)
	}
	r.get("/bundles").want(200, "").into(&page)
	if len(page.Items) != 2 {
		t.Fatalf("%d items, want 2", len(page.Items))
	}
}

func TestOpsActivateBundleRefusalsAndSuccess(t *testing.T) {
	r := newOpsRig(t)
	floor := int64(10)
	active := addBundle(r, "node", 10, "active", &floor)
	low := addBundle(r, "node", 9, "staged", nil)
	ok := addBundle(r, "node", 11, "staged", nil)
	// A data kind is activated by its importer; a request for :activate on one would only end in kind_refused at the worker (O13-r1-3).
	data := addBundle(r, "filters", 12, "staged", nil)
	r.post("/bundles/"+data.ID.String()+":activate", nil).want(422, "kind_refused")
	r.post("/bundles/"+uuid.NewString()+":activate", nil).want(404, "not_found")
	r.post("/bundles/"+active.ID.String()+":activate", nil).want(409, "bundle_state")
	r.post("/bundles/"+low.ID.String()+":activate", nil).want(409, "below_min_version")
	if len(r.f.requests) != 0 || len(r.f.audits) != 0 {
		t.Fatal("a refusal wrote")
	}
	r.post("/bundles/"+ok.ID.String()+":activate", nil).want(202, "")
	if len(r.f.requests) != 1 || r.f.requests[0].Action != "activate" || r.f.requests[0].Kind != "node" || r.f.requests[0].Version != 11 {
		t.Fatalf("requests = %+v", r.f.requests)
	}
	if got := r.auditActions(); len(got) != 1 || got[0] != "bundle.activate" {
		t.Fatalf("audit = %v", got)
	}
}

func TestOpsRollbackBundleGoesBackToThePreviousRow(t *testing.T) {
	r := newOpsRig(t)
	floor := int64(5)
	xray := addBundle(r, "xray", 3, "active", nil)
	lone := addBundle(r, "filters", 8, "active", nil)
	addBundle(r, "geoip", 4, "previous", nil)
	geo := addBundle(r, "geoip", 6, "active", nil)
	staged := addBundle(r, "geoip", 9, "staged", nil)
	// Services has a previous row too, and the worker would change nothing for it (p6-catalog 6.5): refused here, or the console says it asked.
	svc := addBundle(r, "services", 10, "active", nil)
	addBundle(r, "services", 4, "previous", nil)
	r.post("/bundles/"+xray.ID.String()+":rollback", nil).want(422, "kind_refused")
	r.post("/bundles/"+svc.ID.String()+":rollback", nil).want(422, "kind_refused")
	r.post("/bundles/"+staged.ID.String()+":rollback", nil).want(409, "bundle_state")
	r.post("/bundles/"+lone.ID.String()+":rollback", nil).want(409, "bundle_state")
	tooOld := addBundle(r, "filters", 10, "active", &floor)
	addBundle(r, "filters", 4, "previous", nil)
	r.post("/bundles/"+tooOld.ID.String()+":rollback", nil).want(409, "below_min_version")
	if len(r.f.requests) != 0 {
		t.Fatal("a refusal queued a request")
	}
	r.post("/bundles/"+geo.ID.String()+":rollback", nil).want(202, "")
	if len(r.f.requests) != 1 || r.f.requests[0].Action != "rollback" || r.f.requests[0].Version != 4 {
		t.Fatalf("requests = %+v", r.f.requests)
	}
	if got := r.auditActions(); len(got) != 1 || got[0] != "bundle.rollback" {
		t.Fatalf("audit = %v", got)
	}
	// A second one of the kind while the first waits or runs is refused (6.2 item 5). Run after the first it would find nothing to go back to,
	// and that answer would be the newest of the kind: a failure on the page for a rollback that worked. Mutations: no check; only the waiting
	// one counted (the running one lets a second in).
	r.post("/bundles/"+geo.ID.String()+":rollback", nil).want(409, "rollback_open")
	done := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	r.f.requests[0].DoneAt, r.f.requests[0].ResultCode = &done, store.RollbackRunning
	r.post("/bundles/"+geo.ID.String()+":rollback", nil).want(409, "rollback_open")
	if len(r.f.requests) != 1 || len(r.f.audits) != 1 {
		t.Fatalf("a refusal wrote: %d requests, audit %v", len(r.f.requests), r.auditActions())
	}
	// One kind does not hold up another, and an answered one holds up nothing.
	filters := addBundle(r, "filters", 20, "active", nil)
	r.post("/bundles/"+filters.ID.String()+":rollback", nil).want(202, "")
	r.f.requests[0].ResultCode = "files_missing"
	r.post("/bundles/"+geo.ID.String()+":rollback", nil).want(202, "")
}

// GET /updates says what became of the newest rollback of a class (6.2 item 5): the route that asked answered 202, and the class's row keeps
// the state of the class. It fails when an answered failure is not shown (also the `import_failed` a killed worker leaves), when a waiting or
// running one is shown as failed or not shown as running, when a failure stays after the content it wanted has gone into use (the repair's
// publish of a rolled-back month, a restore released since), when a later daily build of the catalogue hides one, or when an older failure
// shows behind a newer request.
func TestOpsListUpdatesSaysARollbackThatDidNotGoBack(t *testing.T) {
	done := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	before, after := done.Add(-time.Hour), done.Add(time.Hour)
	asked := func(kind, code string) store.BundleRequest {
		r := store.BundleRequest{ID: uuid.New(), Action: "rollback", Kind: kind, Version: 1, ResultCode: code}
		if code != "" {
			r.DoneAt = &done
		}
		return r
	}
	active := func(kind string, at time.Time) store.Bundle {
		return store.Bundle{ID: uuid.New(), Kind: kind, Version: 9, State: "active", ActivatedAt: &at}
	}
	pair := []byte(`{"pair":true}`)
	for _, c := range []struct {
		name     string
		requests []store.BundleRequest
		bundles  []store.Bundle
		versions []store.CatalogVersion
		want     map[gen.UpdateClassName]string
		running  []gen.UpdateClassName
	}{
		{name: "none asked", bundles: []store.Bundle{active("geoip", before)}},
		{name: "the publish was refused", requests: []store.BundleRequest{asked("geoip", "root_expired")},
			bundles: []store.Bundle{active("geoip", before)}, want: map[gen.UpdateClassName]string{"geoip": "root_expired"}},
		{name: "a killed worker", requests: []store.BundleRequest{asked("geoip", "import_failed")},
			want: map[gen.UpdateClassName]string{"geoip": "import_failed"}},
		{name: "the repair published the month", requests: []store.BundleRequest{asked("geoip", "root_expired")}, bundles: []store.Bundle{active("geoip", after)}},
		{name: "a newer request not yet taken", requests: []store.BundleRequest{asked("geoip", "files_missing"), asked("geoip", "")},
			running: []gen.UpdateClassName{"geoip"}},
		// The claim the worker writes before the importer runs: a catalogue build can take minutes, and both pages poll every 15 s.
		{name: "one that runs", requests: []store.BundleRequest{asked("filters", store.RollbackRunning)}, running: []gen.UpdateClassName{"filters"}},
		{name: "a services request still open", requests: []store.BundleRequest{asked("services", "")}},
		{name: "a newer rollback that went back", requests: []store.BundleRequest{asked("geoip", "files_missing"), asked("geoip", "ok")}},
		{name: "a daily build of the catalogue since", requests: []store.BundleRequest{asked("filters", "held")},
			bundles:  []store.Bundle{active("geoip", after)},
			versions: []store.CatalogVersion{{State: "current", Trigger: "schedule", ReleasedAt: &after}},
			want:     map[gen.UpdateClassName]string{"filters": "held"}},
		{name: "a restore released before the request", requests: []store.BundleRequest{asked("filters", "held")},
			versions: []store.CatalogVersion{{State: "current", Trigger: "restore", ReleasedAt: &before, Inputs: pair}},
			want:     map[gen.UpdateClassName]string{"filters": "held"}},
		{name: "the restore released since", requests: []store.BundleRequest{asked("filters", "import_failed")},
			versions: []store.CatalogVersion{{State: "current", Trigger: "restore", ReleasedAt: &after, Inputs: pair}}},
		// A later build replaces the restore as the current version, and the restore still went back.
		{name: "a restore released since, then a daily build", requests: []store.BundleRequest{asked("filters", "import_failed")},
			versions: []store.CatalogVersion{{State: "current", Trigger: "schedule", ReleasedAt: &after}, {State: "previous", Trigger: "restore", ReleasedAt: &after, Inputs: pair}}},
		{name: "a restore that failed after its release", requests: []store.BundleRequest{asked("filters", "held")},
			versions: []store.CatalogVersion{{State: "failed", Trigger: "restore", ReleasedAt: &after, Inputs: pair}}, want: map[gen.UpdateClassName]string{"filters": "held"}},
		// One source put back, of the filters or of the services, and the restore the worker owes after a refused build: neither is what the
		// rollback was asked to do, and the unwanted list may still be in use.
		{name: "a restore of one source since", requests: []store.BundleRequest{asked("filters", "files_missing")},
			versions: []store.CatalogVersion{{State: "current", Trigger: "restore", ReleasedAt: &after, Inputs: []byte(`{"swap":[{"source":"base"}]}`)}},
			want:     map[gen.UpdateClassName]string{"filters": "files_missing"}},
		{name: "an owed restore since", requests: []store.BundleRequest{asked("filters", "import_failed")},
			versions: []store.CatalogVersion{{State: "current", Trigger: "restore", ReleasedAt: &after, Inputs: []byte(`{}`)}},
			want:     map[gen.UpdateClassName]string{"filters": "import_failed"}},
		{name: "a services request of an earlier release", requests: []store.BundleRequest{asked("services", "held")}},
	} {
		r := newOpsRig(t)
		r.f.requests, r.f.bundles, r.f.versions = c.requests, c.bundles, c.versions
		var v gen.UpdatesView
		r.get("/updates").want(200, "").into(&v)
		got := map[gen.UpdateClassName]string{}
		var running []gen.UpdateClassName
		for _, it := range v.Items {
			if it.RollbackError != nil {
				got[it.Class] = *it.RollbackError
			}
			if it.RollbackRunning != nil && *it.RollbackRunning {
				running = append(running, it.Class)
			}
		}
		if !maps.Equal(got, c.want) {
			t.Errorf("%s: rollback_error %v, want %v", c.name, got, c.want)
		}
		if !slices.Equal(running, c.running) {
			t.Errorf("%s: rollback_running %v, want %v", c.name, running, c.running)
		}
		// The switch answers the same row, so the page does not drop the note when an admin moves it.
		var row gen.UpdateRow
		r.put("/updates/geoip", gen.UpdateEnabledRequest{Enabled: false}).want(200, "").into(&row)
		if (row.RollbackError != nil) != (c.want["geoip"] != "") {
			t.Errorf("%s: PUT answers rollback_error %v", c.name, row.RollbackError)
		}
		if (row.RollbackRunning != nil) != slices.Contains(c.running, "geoip") {
			t.Errorf("%s: PUT answers rollback_running %v", c.name, row.RollbackRunning)
		}
	}
}
