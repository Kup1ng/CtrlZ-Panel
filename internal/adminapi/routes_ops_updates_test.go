package adminapi

import (
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// These tests run under -short: the routes of p6-ops 10.1 over a fake store (see opsRig). Each refusal also asserts that nothing moved.

func TestOpsListUpdatesGivesTheTenClassesAndTheirPathTexts(t *testing.T) {
	r := newOpsRig(t)
	r.f.classes[0].LastError, r.f.classes[0].AvailableNote = "held", "waiting for approval"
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
		"os": gen.UpdateRowPathBundle, "panel": gen.UpdateRowPathServerBundle, "certificate": gen.UpdateRowPathCertificateUpload,
	}
	for c, p := range want {
		if paths[c] != p {
			t.Errorf("path of %s = %q, want %q", c, paths[c], p)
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
	active := addBundle(r, "geoip", 10, "active", &floor)
	low := addBundle(r, "geoip", 9, "staged", nil)
	ok := addBundle(r, "geoip", 11, "staged", nil)
	r.post("/bundles/"+uuid.NewString()+":activate", nil).want(404, "not_found")
	r.post("/bundles/"+active.ID.String()+":activate", nil).want(409, "bundle_state")
	r.post("/bundles/"+low.ID.String()+":activate", nil).want(409, "below_min_version")
	if len(r.f.requests) != 0 || len(r.f.audits) != 0 {
		t.Fatal("a refusal wrote")
	}
	r.post("/bundles/"+ok.ID.String()+":activate", nil).want(202, "")
	if len(r.f.requests) != 1 || r.f.requests[0].Action != "activate" || r.f.requests[0].Kind != "geoip" || r.f.requests[0].Version != 11 {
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
	staged := addBundle(r, "services", 9, "staged", nil)
	tooOld := addBundle(r, "services", 10, "active", &floor)
	addBundle(r, "services", 4, "previous", nil)
	r.post("/bundles/"+xray.ID.String()+":rollback", nil).want(422, "kind_refused")
	r.post("/bundles/"+staged.ID.String()+":rollback", nil).want(409, "bundle_state")
	r.post("/bundles/"+lone.ID.String()+":rollback", nil).want(409, "bundle_state")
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
}
