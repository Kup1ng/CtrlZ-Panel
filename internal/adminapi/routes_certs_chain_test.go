package adminapi

import (
	"encoding/pem"
	"testing"
	"time"
)

// Finding node-keys-1: what the upload stores is the verified path, not the bytes of the upload, because every node refuses a
// bundle that holds a stranger or a certificate twice and the panel would never hear of it. Fails if the route stores
// chain_pem as it came.
func TestAnUploadedChainIsStoredAsTheVerifiedPath(t *testing.T) {
	r := newIntakeRig(t)
	b, _ := r.admin(t)
	b.put("/settings/domain", map[string]any{"dns_zone": "dns.example.ir", "panel_host": "panel.example.ir", "admin_host": "admin.example.ir"}).want(200, "")

	clean, key := r.ca.leaf(t, 60*24*time.Hour, "dns.example.ir", "*.dns.example.ir", "*.verify.dns.example.ir")
	inter := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.ca.inter.Raw}))
	stranger := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: newTestCA(t).inter.Raw}))
	var c certCreated
	b.post("/certificates", certBody("wildcard", clean+stranger+inter, key)).want(201, "").json(&c)
	var stored string
	r.env.Scan(t, `SELECT chain_pem FROM ctrlz.certificates WHERE id = $1`, []any{c.ID}, &stored)
	if stored != clean {
		t.Fatalf("stored %d bytes, want the leaf and its intermediate alone (%d bytes)", len(stored), len(clean))
	}

	repeated, repeatedKey := r.ca.leaf(t, 60*24*time.Hour, "dns.example.ir", "*.dns.example.ir", "*.verify.dns.example.ir", "dns.example.ir")
	b.post("/certificates", certBody("wildcard", repeated, repeatedKey)).want(422, "cert_invalid") // a node takes three names, each once
}
