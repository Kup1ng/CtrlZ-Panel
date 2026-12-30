package adminapi

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/bundleroot"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

func addNode(r *opsRig, status, versionInfo string) uuid.UUID {
	id := uuid.New()
	r.f.nodes[id] = store.NodeRow{ID: id, Slot: len(r.f.nodes) + 1, Name: "n" + id.String()[:4], Status: status, VersionInfo: []byte(versionInfo)}
	return id
}

func TestOpsNodeBundlesReadWhatTheHubKeptOfTheHeartbeat(t *testing.T) {
	r := newOpsRig(t)
	addBundle(r, "geoip", 12, "active", nil)
	addBundle(r, "xray", 4, "staged", nil)
	id := addNode(r, "active", `{"bundles":[{"kind":"KIND_GEOIP","version":12,"state":"BUNDLE_REPORT_STATE_READY","installed_version":11},
	  {"kind":"xray","version":4,"state":"failed","code":"hash_mismatch"}],"root_version":3,
	  "root_zone":{"state":"fresh","serial":2026120600,"expires_at":1796000000},"reboot_required":true,"os_version":"ubuntu 24.04"}`)
	r.f.wants[id] = []store.NodeBundleWant{{NodeID: id, Kind: "xray", Version: 4}}
	r.get("/nodes/"+uuid.NewString()+"/bundles").want(404, "not_found")
	var v gen.NodeBundlesView
	r.get("/nodes/"+id.String()+"/bundles").want(200, "").into(&v)
	byKind := map[gen.NodeBundleRowKind]gen.NodeBundleRow{}
	for _, it := range v.Items {
		byKind[it.Kind] = it
	}
	geo, xr := byKind["geoip"], byKind["xray"]
	if geo.Wanted == nil || *geo.Wanted != 12 || geo.Fetched == nil || *geo.Fetched != 12 || geo.Installed == nil || *geo.Installed != 11 {
		t.Errorf("geoip row = %+v", geo)
	}
	if xr.Wanted == nil || *xr.Wanted != 4 || xr.Fetched != nil || xr.FetchState == nil || *xr.FetchState != "failed" || xr.FetchCode == nil || *xr.FetchCode != "hash_mismatch" {
		t.Errorf("xray row = %+v", xr)
	}
	if _, has := byKind["unbound"]; has {
		t.Error("a kind with nothing wanted and nothing reported is listed")
	}
	if v.RootVersion == nil || *v.RootVersion != 3 || !v.RebootRequired || v.OsVersion == nil || *v.OsVersion != "ubuntu 24.04" {
		t.Errorf("view = %+v", v)
	}
	if v.RootZone == nil || v.RootZone.State != "fresh" || v.RootZone.Serial == nil || *v.RootZone.Serial != 2026120600 {
		t.Errorf("root zone = %+v", v.RootZone)
	}
}

func TestOpsFetchNodeBundleWritesTheWantForAnActiveNodeAndAStagedVersion(t *testing.T) {
	r := newOpsRig(t)
	addBundle(r, "xray", 4, "staged", nil)
	addBundle(r, "xray", 3, "previous", nil)
	addBundle(r, "services", 9, "active", nil)
	live, down := addNode(r, "active", `{}`), addNode(r, "revoked", `{}`)
	body := func(kind string, v int64) gen.NodeBundleFetchRequest {
		return gen.NodeBundleFetchRequest{Kind: gen.BundleKind(kind), Version: v}
	}
	r.post("/nodes/"+live.String()+"/bundles:fetch", body("services", 9)).want(422, "kind_refused")
	r.post("/nodes/"+live.String()+"/bundles:fetch", body("geoip", 9)).want(422, "kind_refused")
	r.post("/nodes/"+down.String()+"/bundles:fetch", body("xray", 4)).want(409, "node_state")
	r.post("/nodes/"+live.String()+"/bundles:fetch", body("xray", 3)).want(409, "bundle_state")
	r.post("/nodes/"+live.String()+"/bundles:fetch", body("xray", 99)).want(409, "bundle_state")
	r.post("/nodes/"+uuid.NewString()+"/bundles:fetch", body("xray", 4)).want(404, "not_found")
	if len(r.f.wants) != 0 || len(r.f.audits) != 0 {
		t.Fatalf("a refusal wrote: %v %v", r.f.wants, r.auditActions())
	}
	r.post("/nodes/"+live.String()+"/bundles:fetch", body("xray", 4)).want(202, "")
	if w := r.f.wants[live]; len(w) != 1 || w[0].Kind != "xray" || w[0].Version != 4 || w[0].CreatedBy != r.admin {
		t.Fatalf("wants = %+v", w)
	}
	if a := r.auditActions(); len(a) != 1 || a[0] != "node.bundle_fetch" {
		t.Fatalf("audit = %v", a)
	}
}

func TestOpsTrustShowsTheRootGrantsAndEachNodesRootVersion(t *testing.T) {
	r := newOpsRig(t)
	r.get("/trust").want(503, "service_unavailable") // no trust directory mounted
	dir := t.TempDir()
	r.s.d.Trust = bundleroot.New(dir)
	r.get("/trust").want(503, "service_unavailable") // mounted, no root.json yet
	pub, _, _ := ed25519.GenerateKey(nil)
	exp := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC).Unix()
	root := &signv1.Root{Version: 4, ExpiresAt: exp, Threshold: 1,
		Keys:  []*signv1.PublicKey{{KeyId: []byte{0xab, 0xcd}, Ed25519: pub}},
		Roles: []*signv1.RoleGrant{{Role: signv1.Role_ROLE_BUNDLE, KeyIds: [][]byte{{0xab, 0xcd}}, Threshold: 1, ExpiresAt: exp - 86400}}}
	raw, err := protojson.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "root.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	addNode(r, "active", `{"root_version":4}`)
	addNode(r, "active", `{}`)
	var v gen.TrustView
	r.get("/trust").want(200, "").into(&v)
	if v.RootVersion != 4 || !v.RootExpiresAt.Equal(time.Unix(exp, 0)) || len(v.Grants) != 1 || v.Grants[0].Role != "bundle" || v.Grants[0].KeyIds[0] != "abcd" {
		t.Fatalf("view = %+v", v)
	}
	if len(v.Nodes) != 2 || v.Nodes[0].RootVersion == nil || *v.Nodes[0].RootVersion != 4 || v.Nodes[1].RootVersion != nil {
		t.Fatalf("nodes = %+v", v.Nodes)
	}
	if len(r.f.audits) != 0 {
		t.Fatal("a read wrote an audit row")
	}
}

// O13-r1-13: a node writes version_info through its heartbeat, so every value is held to the bound of the response schema before it reaches the
// page.
//
// Fails if: parseNodeBundleInfo passes the code, the root zone state, the versions or the serial of a node as they came.
func TestOpsNodeBundlesHoldWhatANodeSaysToTheBoundsOfTheSchema(t *testing.T) {
	r := newOpsRig(t)
	addBundle(r, "xray", 4, "staged", nil)
	id := addNode(r, "active", `{"bundles":[{"kind":"xray","version":4,"state":"failed","code":"Not A Word, and far too long to be one of ours xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx","installed_version":-5}],
	  "root_version":-1,"root_zone":{"state":"pwned","serial":2026120600}}`)
	var v gen.NodeBundlesView
	r.get("/nodes/"+id.String()+"/bundles").want(200, "").into(&v)
	if len(v.Items) != 1 || v.Items[0].FetchCode != nil || v.Items[0].Installed != nil {
		t.Errorf("rows = %+v", v.Items)
	}
	if v.RootVersion != nil || v.RootZone != nil {
		t.Errorf("root version %v, root zone %+v: a value outside the schema was passed on", v.RootVersion, v.RootZone)
	}

	id = addNode(r, "active", `{"root_zone":{"state":"fresh","serial":4294967296,"expires_at":99999999999999}}`)
	r.get("/nodes/"+id.String()+"/bundles").want(200, "").into(&v)
	if v.RootZone == nil || v.RootZone.State != "fresh" || v.RootZone.Serial != nil || v.RootZone.ExpiresAt != nil {
		t.Errorf("root zone = %+v, want the state only", v.RootZone)
	}
}
