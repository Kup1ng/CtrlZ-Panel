package adminapi

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
	"github.com/Kup1ng/CtrlZ-Shared/netclass"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubtoken"
	"github.com/Kup1ng/CtrlZ-Panel/internal/nodeadmin"
)

// The seeded nodes of the catalog fixture (internal/store/catalogtest seed.go): two active nodes, a pair and the
// global pair. Their addresses are documentation ranges and they have no key, so a PairTable built from them is
// invalid; the tests that confirm a node make them what a real node is first.
const (
	seedNode1 = "00000000-0000-7000-8000-0000000000c1"
	seedNode2 = "00000000-0000-7000-8000-0000000000c2"
)

// seedRealNodes gives the two seeded nodes a public address, a proxy address and a key, so the table of the
// panel is valid before the test adds a third node.
func (r *rig) seedRealNodes(t *testing.T) {
	t.Helper()
	for i, id := range []string{seedNode1, seedNode2} {
		r.env.Exec(t, `UPDATE ctrlz.nodes SET dns_advertised_ip = $2, proxy_advertised_ip = $3, spki_sha256 = sha256(convert_to($4, 'UTF8')) WHERE id = $1`,
			id, fmt.Sprintf("93.184.216.%d", i+1), fmt.Sprintf("93.184.216.%d", i+101), "seed-key-"+id)
	}
}

// record inserts an enrolment as the hub leaves it after Enroll: one issued row, then the frozen record in one
// UPDATE. label makes the key (the same label is the same key). It returns the id and the fingerprint.
func (r *rig) record(t *testing.T, label, dnsBind, dnsAdv, proxyBind, proxyAdv string) (id, fp string) {
	return r.recordFree(t, label, wire.MinFreeIPNodeVersion, dnsBind, dnsAdv, proxyBind, proxyAdv, "", "")
}

// recordFree is record with the version the host reported and the free pair it sent ("" for none). The frozen-record trigger lets the
// first Enroll write the whole record once and never again, so a test that needs another version or pair makes another record.
func (r *rig) recordFree(t *testing.T, label, version, dnsBind, dnsAdv, proxyBind, proxyAdv, freeBind, freeAdv string) (id, fp string) {
	t.Helper()
	return r.recordFrom(t, "203.0.113.77", label, version, dnsBind, dnsAdv, proxyBind, proxyAdv, freeBind, freeAdv)
}

// recordFrom is recordFree with the source address `Enroll` saw, which is also the address the record is bound to: the hub
// admits no other.
func (r *rig) recordFrom(t *testing.T, from, label, version, dnsBind, dnsAdv, proxyBind, proxyAdv, freeBind, freeAdv string) (id, fp string) {
	t.Helper()
	r.env.Scan(t, `INSERT INTO ctrlz.node_enrollments (token_hash, expires_at, bound_ip) VALUES (sha256(convert_to($1, 'UTF8')), now() + interval '15 minutes', $2::text::inet) RETURNING id::text`,
		[]any{"token-" + uuid.NewString(), from}, &id)
	r.env.Exec(t, `UPDATE ctrlz.node_enrollments SET csr_der = '\x01', spki_sha256 = sha256(convert_to($2, 'UTF8')),
  key_fingerprint = encode(sha256(convert_to($2, 'UTF8')), 'hex'), hostname = 'node-host', os_release = 'Ubuntu 24.04', node_version = $7,
  dns_bind_ip = $3, dns_advertised_ip = $4, proxy_bind_ip = $5, proxy_advertised_ip = $6,
  free_bind_ip = NULLIF($8::text, '')::inet, free_advertised_ip = NULLIF($9::text, '')::inet,
  enrolled_from = $10::text::inet, enrolled_at = now(), state = 'pending_approval' WHERE id = $1`, id, label, dnsBind, dnsAdv, proxyBind, proxyAdv, version, freeBind, freeAdv, from)
	r.env.Scan(t, `SELECT key_fingerprint FROM ctrlz.node_enrollments WHERE id = $1`, []any{id}, &fp)
	return id, fp
}

// goodRecord is a record whose addresses make a valid table next to the seeded nodes.
func (r *rig) goodRecord(t *testing.T, label string, n int) (id, fp string) {
	return r.record(t, label, "10.0.0.5", fmt.Sprintf("93.184.217.%d", n), "10.0.0.6", fmt.Sprintf("93.184.217.%d", n+100))
}

// TestConfirmKeepsAPrivateEnrolSourceAsPanelSource (p6-ops 9.5): the address the host enrolled from becomes nodes.panel_source_ip
// when it is a private path, or the public address the admin wrote on the enrolment. The host firewall opens the hub and
// chrony to it, so a public source nobody named (a NAT many hosts share) is not kept, and a record that came from a proxy
// address, which is in no set, is refused. A private DNS bind address the host did enrol from is kept: the firewall adds no
// private bind address by itself, so without it the node is shut out once its certificate is issued.
//
// Mutations it catches: the route not setting the column; keeping the source whatever its class or whatever it equals; the
// bound address not reaching the rule; dropping the DNS bind address; confirming a record that came from a proxy address,
// with the other nodes' proxy addresses or the new node's own pair not asked; the audit row not saying whether the
// confirmation kept a source, or carrying the address.
func TestConfirmKeepsAPrivateEnrolSourceAsPanelSource(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.seedRealNodes(t)
	record := func(n int, what, from string) (id, fp string) {
		t.Helper()
		return r.recordFrom(t, from, what, wire.MinFreeIPNodeVersion, fmt.Sprintf("10.0.1.%d", n), fmt.Sprintf("93.184.217.%d", n),
			fmt.Sprintf("10.0.2.%d", n), fmt.Sprintf("93.184.217.%d", n+100), "", "")
	}
	confirm := func(n int, what, from string, named bool) (nodeID, kept string) {
		t.Helper()
		id, fp := record(n, what, from)
		if !named {
			// A record of the release before: issued with no address.
			r.env.Exec(t, `UPDATE ctrlz.node_enrollments SET bound_ip = NULL WHERE id = $1`, id)
		}
		var done struct {
			NodeID string `json:"node_id"`
		}
		b.post("/node-enrollments/"+id+":confirm", map[string]any{"fingerprint": fp, "name": fmt.Sprintf("node-%d", n)}).want(201, "").json(&done)
		r.env.Scan(t, `SELECT COALESCE(host(panel_source_ip), '') FROM ctrlz.nodes WHERE id = $1`, []any{done.NodeID}, &kept)
		// The node shows the opening, and only when there is one: nothing else tells the admin that the panel host lets
		// this address in for the life of the node. Mutation: the column left out of the read or of the view.
		var view map[string]any
		b.get("/nodes/"+done.NodeID).want(200, "").json(&view)
		if shown, _ := view["panel_source_ip"].(string); shown != kept {
			t.Errorf("%s: the node shows panel_source_ip %q, the row holds %q", what, shown, kept)
		}
		var said, params string
		r.env.Scan(t, `SELECT params ->> 'panel_source', params::text FROM ctrlz.audit_log WHERE action = 'node_enrollment.confirm' AND params ->> 'node_id' = $1`,
			[]any{done.NodeID}, &said, &params)
		if said != strconv.FormatBool(kept != "") || strings.Contains(params, from) {
			t.Errorf("%s: kept %q, the audit params are %s", what, kept, params)
		}
		return done.NodeID, kept
	}
	// This node stays: its proxy bind address, 10.0.2.1, is the "proxy address of any node" of a later case.
	if _, kept := confirm(1, "a private path", "10.77.0.7", true); kept != "10.77.0.7" {
		t.Fatalf("a private enrol source gave panel_source_ip %q", kept)
	}
	for i, c := range []struct {
		what, from, want string
		named            bool
	}{
		{"a public source the admin named", "93.184.217.250", "93.184.217.250", true},
		{"a public source of a record with no address", "93.184.217.251", "", false},
		{"its private DNS bind address", "10.0.1.4", "10.0.1.4", true},
	} {
		id, kept := confirm(i+2, c.what, c.from, c.named)
		if kept != c.want {
			t.Errorf("%s gave panel_source_ip %q, want %q", c.what, kept, c.want)
		}
		// Four slots and two seeded nodes: the next case needs this one's.
		r.env.Exec(t, `DELETE FROM ctrlz.nodes WHERE id = $1`, id)
	}
	for n, c := range map[int]struct{ what, from string }{5: {"its own proxy address", "10.0.2.5"}, 6: {"another node's proxy address", "10.0.2.1"}} {
		id, fp := record(n, c.what, c.from)
		before := r.count(t, `SELECT count(*) FROM ctrlz.nodes`)
		resp := b.post("/node-enrollments/"+id+":confirm", map[string]any{"fingerprint": fp, "name": "n"}).want(422, "address_refused")
		if !strings.Contains(string(resp.Body), "enrolled_from") || r.count(t, `SELECT count(*) FROM ctrlz.nodes`) != before {
			t.Errorf("%s: %s", c.what, resp.Body)
		}
	}
}

// testInstaller makes an installer over an in-memory pin file and one signed node bundle.
func testInstaller(t *testing.T) *nodeadmin.Installer { return testInstallerAt(t, 0) }

// testInstallerAt is testInstaller with the node floor of versions.json at floor (0: no versions.json, as before the file existed).
func testInstallerAt(t *testing.T, floor uint64) *nodeadmin.Installer {
	return testInstallerFor(t, floor, "hub.example.test")
}

// testInstallerFor is testInstallerAt with the hub host the command names.
func testInstallerFor(t *testing.T, floor uint64, hubHost string) *nodeadmin.Installer {
	t.Helper()
	now := time.Now()
	var keys []*signv1.PublicKey
	var priv []ed25519.PrivateKey
	var ids [][]byte
	for i := 0; i < 3; i++ {
		pub, pk, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		id := manifest.KeyID(pub)
		keys = append(keys, &signv1.PublicKey{KeyId: id, Ed25519: pub})
		priv, ids = append(priv, pk), append(ids, id)
	}
	exp := now.Add(365 * 24 * time.Hour).Unix()
	root := &signv1.Root{Version: 1, ExpiresAt: exp, Keys: keys, Threshold: 2, RootKeyIds: ids,
		Roles: []*signv1.RoleGrant{{Role: signv1.Role_ROLE_BUNDLE, KeyIds: ids, Threshold: 2, ExpiresAt: exp}}}
	rj, err := protojson.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	script := []byte("#!/bin/sh\necho node\n")
	sum := sha256.Sum256(script)
	m := &signv1.Manifest{Kind: signv1.Kind_KIND_NODE, Version: 1, CreatedAt: now.Unix(), ExpiresAt: exp, MinVersion: 1,
		Files: []*signv1.FileEntry{{Path: "packaging/install/node.sh", Sha256: sum[:], Size: uint64(len(script))}}}
	payload, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	typ := manifest.ManifestPayloadType(signv1.Kind_KIND_NODE)
	env := &signv1.Envelope{PayloadType: typ, Payload: payload}
	for i := 0; i < 2; i++ {
		env.Signatures = append(env.Signatures, &signv1.Signature{KeyId: ids[i], Sig: ed25519.Sign(priv[i], manifest.SigningInput(typ, payload))})
	}
	ej, err := protojson.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	trust := fstest.MapFS{"root.json": {Data: rj}}
	if floor > 0 {
		trust["versions.json"] = &fstest.MapFile{Data: []byte(fmt.Sprintf(`{"node": %d, "panel": 1}`, floor))}
	}
	pin := sha256.Sum256([]byte("hub key"))
	inst, err := nodeadmin.NewInstaller(nodeadmin.InstallConfig{
		HubHost: hubHost, PanelHost: "panel.example.test",
		Public:  fstest.MapFS{"hub_tls.spki": {Data: []byte(base64.StdEncoding.EncodeToString(pin[:]) + "\n")}},
		Bundles: fstest.MapFS{"node/1/manifest.json": {Data: ej}},
		Trust:   trust,
	})
	if err != nil {
		t.Fatal(err)
	}
	return inst
}

// withInstall puts an installer on the rig's handler, as the admin process has one when the hub volumes are mounted.
func (r *rig) withInstall(t *testing.T) {
	t.Helper()
	inst := testInstaller(t)
	r.h = r.handler(t, func(d *Deps) { d.Install = inst })
}

var enrollBody = map[string]any{
	"bound_ip": "203.0.113.77", "dns_bind_ip": "10.0.0.5", "dns_advertised_ip": "93.184.216.34", "proxy_bind_ip": "10.0.0.6", "proxy_advertised_ip": "93.184.216.134",
}

func withBody(extra map[string]any) map[string]any {
	m := map[string]any{}
	for k, v := range enrollBody {
		m[k] = v
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

// TestCreateNodeEnrollment covers POST /node-enrollments (p4-nodes 4.2 step 1).
func TestCreateNodeEnrollment(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	rows := `SELECT count(*) FROM ctrlz.node_enrollments`
	before := r.count(t, rows)

	// A panel with no install files cannot show a command, and then it makes no enrolment either.
	b.post("/node-enrollments", enrollBody).want(503, "service_unavailable")
	if r.count(t, rows) != before {
		t.Fatal("an enrolment was made although no command could be shown")
	}

	// A node bundle below the floor of versions.json is no bundle (p6-ops 6.2 item 10): the answer is its own code, and again no enrolment.
	r.h = r.handler(t, func(d *Deps) { d.Install = testInstallerAt(t, 2) })
	b.post("/node-enrollments", enrollBody).want(409, "no_node_bundle")
	if r.count(t, rows) != before {
		t.Fatal("an enrolment was made although no node bundle passed")
	}

	r.withInstall(t)
	var out struct {
		ID      string `json:"id"`
		Expires string `json:"expires_at"`
		Command string `json:"install_command"`
	}
	b.post("/node-enrollments", enrollBody).want(201, "").json(&out)
	if !strings.HasPrefix(out.Command, " curl -k --connect-timeout 40 --pinnedpubkey sha256//") || !strings.Contains(out.Command, "https://panel.example.test/node-address") || !strings.Contains(out.Command, "--dns-advertised-ip 93.184.216.34") {
		t.Fatalf("command %q", out.Command)
	}
	// The token is in the command and nowhere else: the row holds the SHA-256 of its 32 bytes, and no log line and
	// no audit row has it.
	_, rest, _ := strings.Cut(out.Command, "printf %s '")
	token, _, _ := strings.Cut(rest, "'")
	hash, ok := hubtoken.Parse(token)
	if !ok {
		t.Fatalf("the token %q is not one", token)
	}
	var stored []byte
	var life bool
	var bound string
	r.env.Scan(t, `SELECT token_hash, expires_at - created_at = interval '15 minutes', host(bound_ip) FROM ctrlz.node_enrollments WHERE id = $1`, []any{out.ID}, &stored, &life, &bound)
	if string(stored) != string(hash) || !life || bound != "203.0.113.77" {
		t.Fatalf("stored hash matches: %v, 15 minute life: %v, bound %q", string(stored) == string(hash), life, bound)
	}
	var params string
	r.env.Scan(t, `SELECT params::text FROM ctrlz.audit_log WHERE action = 'node_enrollment.create'`, nil, &params)
	// The address is in the row: the record is deleted some days after it ends. Mutation: the address left out.
	if strings.Contains(params, token) || !strings.Contains(jsonCompact(params), `"bound_ip":"203.0.113.77"`) {
		t.Fatalf("audit params %s", params)
	}
	r.assertQuiet(t, token)
	var page struct {
		Items []map[string]any `json:"items"`
	}
	list := b.get("/node-enrollments").want(200, "")
	list.json(&page)
	if len(page.Items) != 1 || page.Items[0]["state"] != "issued" || strings.Contains(string(list.Body), token) || strings.Contains(string(list.Body), "token") {
		t.Fatalf("list %s", list.Body)
	}

	// Without the address no enrolment is made, and the answer names the field (owner decision 9).
	without := withBody(nil)
	delete(without, "bound_ip")
	resp := b.post("/node-enrollments", without).want(422, "validation_failed")
	if !strings.Contains(string(resp.Body), `"name":"bound_ip"`) || !strings.Contains(string(resp.Body), `"code":"required"`) {
		t.Errorf("the missing address is not named: %s", resp.Body)
	}

	// The addresses: an embedded IPv4 form, a zone, a bind address nobody can bind, and an advertised address that
	// is not public are each refused with the field named.
	bad := []map[string]any{
		{"dns_advertised_ip": "::ffff:93.184.216.34"},
		{"dns_bind_ip": "0.0.0.0"},
		{"bound_ip": "64:ff9b::5db8:d822"},
		{"proxy_advertised_ip": "198.51.100.9"},
	}
	if !netclass.AllowPrivatePairAddrs {
		bad = append(bad, map[string]any{"dns_advertised_ip": "192.168.1.5"})
	}
	for _, extra := range bad {
		resp = b.post("/node-enrollments", withBody(extra)).want(422, "address_refused")
		if !strings.Contains(string(resp.Body), `"fields"`) {
			t.Errorf("%v: no field named in %s", extra, resp.Body)
		}
	}
	// A zone suffix is outside the alphabet of an address in the schema (`%` is not in `ip`), so the boundary refuses it before any
	// rule is asked: 400, with no field named.
	b.post("/node-enrollments", withBody(map[string]any{"proxy_bind_ip": "fe80::1%eth0"})).want(400, "bad_request")
	// The address the enrolment is bound to says why it is refused: a proxy address of this request or of a node, and, when
	// the hub host is an address, one that could not reach it.
	r.seedRealNodes(t)
	for _, c := range []struct{ host, bound, code string }{
		{"hub.example.test", "10.0.0.6", "proxy_address"},
		{"hub.example.test", "93.184.216.134", "proxy_address"},
		{"hub.example.test", "93.184.216.101", "proxy_address"},
		{"hub.example.test", "127.0.0.1", "refused"},
		{"hub.example.test", "fe80::1", "refused"},
		{"93.184.216.200", "2606:4700::1111", "family"},
	} {
		r.h = r.handler(t, func(d *Deps) { d.Install = testInstallerFor(t, 0, c.host) })
		resp = b.post("/node-enrollments", withBody(map[string]any{"bound_ip": c.bound})).want(422, "address_refused")
		if !strings.Contains(string(resp.Body), `"name":"bound_ip"`) || !strings.Contains(string(resp.Body), `"code":"`+c.code+`"`) {
			t.Errorf("%s behind %s: %s, want the code %s", c.bound, c.host, resp.Body, c.code)
		}
	}
	if n := r.count(t, rows); n != before+1 {
		t.Fatalf("%d enrolments, want the one", n)
	}
	// A private address behind a public hub address is taken: through a hairpin NAT or a private route it is the source
	// the panel sees, and a refusal would leave that node with no way to enrol. Mutation: the class judged again.
	r.h = r.handler(t, func(d *Deps) { d.Install = testInstallerFor(t, 0, "93.184.216.200") })
	b.post("/node-enrollments", withBody(map[string]any{"bound_ip": "192.168.1.1"})).want(201, "")
}

// TestSetNodeEnrollmentSource covers POST /node-enrollments/{id}:source (4.2a item 5) and what the list shows of a refused
// source.
//
// Mutations it catches: a route that takes a rejected or expired record; the proxy addresses not asked; a new token or a new
// expiry made; refused_from shown when it is the bound address or after the record is used; the family asked of an address
// the hub itself saw; a private address refused; no audit row, or one that does not say which address was let in before
// and after.
func TestSetNodeEnrollmentSource(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.seedRealNodes(t)
	r.h = r.handler(t, func(d *Deps) { d.Install = testInstallerFor(t, 0, "93.184.216.200") })
	source := func(id string, body map[string]any) *aresp { return b.post("/node-enrollments/"+id+":source", body) }
	to := func(a string) map[string]any { return map[string]any{"bound_ip": a} }
	source(uuid.NewString(), to("93.184.217.9")).want(404, "not_found")

	var out struct {
		ID string `json:"id"`
	}
	b.post("/node-enrollments", withBody(map[string]any{"bound_ip": "93.184.217.7"})).want(201, "").json(&out)
	read := func() (bound, rest string) {
		t.Helper()
		r.env.Scan(t, `SELECT host(bound_ip), encode(token_hash, 'hex') || ' ' || expires_at::text || ' ' || state FROM ctrlz.node_enrollments WHERE id = $1`, []any{out.ID}, &bound, &rest)
		return bound, rest
	}
	_, before := read()

	b.post("/node-enrollments/"+out.ID+":source", map[string]any{}).want(422, "validation_failed")
	for a, code := range map[string]string{"93.184.216.101": "proxy_address", "0.0.0.0": "refused", "2606:4700::1111": "family"} {
		if resp := source(out.ID, to(a)).want(422, "address_refused"); !strings.Contains(string(resp.Body), `"code":"`+code+`"`) {
			t.Errorf("%s: %s, want the code %s", a, resp.Body, code)
		}
	}
	if bound, _ := read(); bound != "93.184.217.7" {
		t.Fatalf("a refused change moved the address to %s", bound)
	}
	// A private address behind the public hub address of this deployment is taken.
	source(out.ID, to("10.9.9.9")).want(204, "")
	source(out.ID, to("93.184.217.9")).want(204, "")
	if bound, after := read(); bound != "93.184.217.9" || after != before {
		t.Fatalf("after the change: bound %s, the rest %q, was %q", bound, after, before)
	}
	if got := r.auditCount(t, "node_enrollment.source"); got != 2 {
		t.Fatalf("%d audit rows", got)
	}
	for _, c := range []struct{ old, new string }{{"93.184.217.7", "10.9.9.9"}, {"10.9.9.9", "93.184.217.9"}} {
		if n := r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'node_enrollment.source' AND params ->> 'old_ip' = $1 AND params ->> 'new_ip' = $2`,
			c.old, c.new); n != 1 {
			t.Errorf("%d audit rows say the address moved from %s to %s", n, c.old, c.new)
		}
	}

	// The hub refused the token from an address of the other family, which the route would otherwise not take.
	r.env.Exec(t, `UPDATE ctrlz.node_enrollments SET refused_from = '2606:4700::5', refused_at = now() WHERE id = $1`, out.ID)
	shown := func() (from, at string) {
		t.Helper()
		var page struct {
			Items []struct {
				ID   string `json:"id"`
				From string `json:"refused_from"`
				At   string `json:"refused_at"`
			} `json:"items"`
		}
		b.get("/node-enrollments").want(200, "").json(&page)
		for _, i := range page.Items {
			if i.ID == out.ID {
				return i.From, i.At
			}
		}
		t.Fatal("the record is not listed")
		return "", ""
	}
	if from, at := shown(); from != "2606:4700::5" || at == "" {
		t.Fatalf("shown %q at %q", from, at)
	}
	source(out.ID, to("2606:4700::5")).want(204, "")
	if from, at := shown(); from != "" || at != "" {
		t.Fatalf("the bound address is still shown as refused: %q %q", from, at)
	}

	// Only an issued and unexpired record.
	r.env.Exec(t, `UPDATE ctrlz.node_enrollments SET expires_at = now() - interval '1 minute' WHERE id = $1`, out.ID)
	source(out.ID, to("93.184.217.9")).want(409, "enrollment_state")
	r.env.Exec(t, `UPDATE ctrlz.node_enrollments SET expires_at = now() + interval '15 minutes', state = 'rejected' WHERE id = $1`, out.ID)
	source(out.ID, to("93.184.217.9")).want(409, "enrollment_state")
	if from, _ := shown(); from != "" {
		t.Fatalf("a rejected record shows %q", from)
	}
	pending, _ := r.goodRecord(t, "source-pending", 30)
	source(pending, to("93.184.217.9")).want(409, "enrollment_state")
	if got := r.auditCount(t, "node_enrollment.source"); got != 3 {
		t.Fatalf("%d audit rows after the refusals, want the three changes", got)
	}
}

// TestConfirmNodeEnrollment covers POST /node-enrollments/{id}:confirm (4.2 step 4).
func TestConfirmNodeEnrollment(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.seedRealNodes(t)
	outbox := r.count(t, `SELECT count(*) FROM ctrlz.policy_outbox`)
	nodes := func() int { return r.count(t, `SELECT count(*) FROM ctrlz.nodes`) }

	b.post("/node-enrollments/"+uuid.NewString()+":confirm", map[string]any{"fingerprint": strings.Repeat("ab", 32), "name": "x"}).want(404, "not_found")

	id, fp := r.goodRecord(t, "first", 1)
	// The fingerprint the admin typed must be the record's.
	wrong := strings.Repeat("0", 64)
	b.post("/node-enrollments/"+id+":confirm", map[string]any{"fingerprint": wrong, "name": "frankfurt"}).want(422, "fingerprint_mismatch")
	if nodes() != 2 {
		t.Fatal("a node row was made for a wrong fingerprint")
	}
	// A record that is not waiting for approval (a token nobody used) is refused.
	var issued string
	r.env.Scan(t, `INSERT INTO ctrlz.node_enrollments (token_hash, expires_at) VALUES (sha256('\x01'), now() + interval '15 minutes') RETURNING id::text`, nil, &issued)
	b.post("/node-enrollments/"+issued+":confirm", map[string]any{"fingerprint": fp, "name": "x"}).want(409, "enrollment_state")

	// Typed from a console as pairs of capitals with colons.
	var pairs []string
	for i := 0; i < len(fp); i += 2 {
		pairs = append(pairs, strings.ToUpper(fp[i:i+2]))
	}
	var done struct {
		NodeID string `json:"node_id"`
		Slot   int    `json:"slot"`
	}
	b.post("/node-enrollments/"+id+":confirm", map[string]any{"fingerprint": strings.Join(pairs, ":"), "name": "frankfurt  "}).want(201, "").json(&done)
	if done.Slot != 3 || done.NodeID == "" {
		t.Fatalf("answer %+v: the two seeded nodes hold slots 1 and 2", done)
	}
	var status, name, key, dns string
	var state, approvedNode string
	r.env.Scan(t, `SELECT status, name, encode(spki_sha256, 'hex'), host(dns_advertised_ip) FROM ctrlz.nodes WHERE id = $1`, []any{done.NodeID}, &status, &name, &key, &dns)
	r.env.Scan(t, `SELECT state, node_id::text FROM ctrlz.node_enrollments WHERE id = $1`, []any{id}, &state, &approvedNode)
	if status != "pending" || name != "frankfurt" || key != fp || dns != "93.184.217.1" || state != "approved" || approvedNode != done.NodeID {
		t.Fatalf("node %q %q %q %q, record %q %q", status, name, key, dns, state, approvedNode)
	}
	// A pending node is in no PairTable and a confirmation writes no policy outbox row (T-081).
	if r.count(t, `SELECT count(*) FROM ctrlz.policy_outbox`) != outbox {
		t.Fatal("the confirmation wrote a policy outbox row")
	}
	var params string
	r.env.Scan(t, `SELECT params::text FROM ctrlz.audit_log WHERE action = 'node_enrollment.confirm'`, nil, &params)
	if !strings.Contains(params, done.NodeID) || strings.Contains(params, fp) {
		t.Fatalf("audit params %s", params)
	}
	// The same record cannot be confirmed twice.
	b.post("/node-enrollments/"+id+":confirm", map[string]any{"fingerprint": fp, "name": "again"}).want(409, "enrollment_state")

	// A key that was admitted is never admitted again: while its node row exists, and after the row is removed.
	again, _ := r.goodRecord(t, "first", 2)
	b.post("/node-enrollments/"+again+":confirm", map[string]any{"fingerprint": fp, "name": "same key"}).want(409, "key_reused")
	r.env.Exec(t, `DELETE FROM ctrlz.nodes WHERE id = $1`, done.NodeID)
	b.post("/node-enrollments/"+again+":confirm", map[string]any{"fingerprint": fp, "name": "same key"}).want(409, "key_reused")
	if nodes() != 2 {
		t.Fatal("a node row was made for a key that was admitted before")
	}
	r.assertQuiet(t)
}

// TestConfirmNodeEnrollmentRefusals: the addresses of the record and the table they would make.
func TestConfirmNodeEnrollmentRefusals(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.seedRealNodes(t)
	nodes := func() int { return r.count(t, `SELECT count(*) FROM ctrlz.nodes`) }
	body := func(fp string) map[string]any { return map[string]any{"fingerprint": fp, "name": "n"} }

	// The record repeats the address of a node in the table: the table would be invalid.
	id, fp := r.record(t, "dup", "10.0.0.5", "93.184.216.1", "10.0.0.6", "93.184.217.150")
	resp := b.post("/node-enrollments/"+id+":confirm", body(fp)).want(422, "table_invalid")
	if !strings.Contains(string(resp.Body), "pair_table") || !strings.Contains(string(resp.Body), "duplicate_dns_ip") {
		t.Errorf("the reason of the table is missing: %s", resp.Body)
	}
	var state string
	r.env.Scan(t, `SELECT state FROM ctrlz.node_enrollments WHERE id = $1`, []any{id}, &state)
	if nodes() != 2 || state != "pending_approval" {
		t.Fatalf("a refused confirmation left %d nodes and the record %q", nodes(), state)
	}
	// A revoked node keeps its address in the table (4.5): it must be removed first.
	r.env.Exec(t, `UPDATE ctrlz.nodes SET status = 'revoked' WHERE id = $1`, seedNode2)
	id2, fp2 := r.record(t, "dup2", "10.0.0.5", "93.184.216.2", "10.0.0.6", "93.184.217.151")
	b.post("/node-enrollments/"+id2+":confirm", body(fp2)).want(422, "table_invalid")

	// No proxy address: the compiler would refuse the table, so the confirmation does.
	id3, fp3 := r.record(t, "noproxy", "10.0.0.5", "93.184.217.60", "10.0.0.6", "93.184.217.160")
	r.env.Exec(t, `ALTER TABLE ctrlz.node_enrollments DISABLE TRIGGER node_enrollments_frozen`)
	r.env.Exec(t, `UPDATE ctrlz.node_enrollments SET proxy_advertised_ip = NULL WHERE id = $1`, id3)
	r.env.Exec(t, `ALTER TABLE ctrlz.node_enrollments ENABLE TRIGGER node_enrollments_frozen`)
	b.post("/node-enrollments/"+id3+":confirm", body(fp3)).want(422, "table_invalid")

	// An advertised address that is not public (outside a lab build), and a bind address nobody can use.
	if !netclass.AllowPrivatePairAddrs {
		id4, fp4 := r.record(t, "private", "10.0.0.5", "192.168.7.7", "10.0.0.6", "93.184.217.161")
		b.post("/node-enrollments/"+id4+":confirm", body(fp4)).want(422, "address_refused")
	}
	id5, fp5 := r.record(t, "unbindable", "0.0.0.0", "93.184.217.70", "10.0.0.6", "93.184.217.170")
	b.post("/node-enrollments/"+id5+":confirm", body(fp5)).want(422, "address_refused")
	// An address that an upstream of a node names is refused by name, not as a bare constraint error at commit.
	r.env.Exec(t, `INSERT INTO ctrlz.node_upstreams (node_id, group_name, position, kind, address, bootstrap_ip)
VALUES ($1, 'g', 0, 'doh', 'https://resolver.example/dns-query', '93.184.217.80')`, seedNode1)
	id6, fp6 := r.record(t, "loop", "10.0.0.5", "93.184.217.80", "10.0.0.6", "93.184.217.180")
	b.post("/node-enrollments/"+id6+":confirm", body(fp6)).want(409, "upstream_loop")
	r.env.Exec(t, `INSERT INTO ctrlz.node_upstreams (node_id, group_name, position, kind, address, bootstrap_ip)
VALUES ($1, 'g', 1, 'doh', 'https://resolver2.example/dns-query', '93.184.217.81')`, seedNode1)
	id7, fp7 := r.recordFree(t, "free-loop", wire.MinFreeIPNodeVersion, "10.0.0.5", "93.184.217.71", "10.0.0.6", "93.184.217.171", "10.0.0.7", "93.184.217.81")
	b.post("/node-enrollments/"+id7+":confirm", body(fp7)).want(409, "upstream_loop")
	if nodes() != 2 {
		t.Fatalf("%d nodes after the refusals, want the two seeded", nodes())
	}
}

// TestConfirmNodeEnrollmentFourNodes: a fifth node is refused (D25), and a freed slot is used first.
func TestConfirmNodeEnrollmentFourNodes(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.seedRealNodes(t)
	for slot := 3; slot <= 4; slot++ {
		r.env.Exec(t, `INSERT INTO ctrlz.nodes (slot, name, dns_bind_ip, dns_advertised_ip, proxy_bind_ip, proxy_advertised_ip, spki_sha256)
VALUES ($1, 'extra', '10.0.0.9', $2, '10.0.0.10', $3, sha256(convert_to($4, 'UTF8')))`,
			slot, fmt.Sprintf("93.184.218.%d", slot), fmt.Sprintf("93.184.218.%d", slot+100), fmt.Sprintf("extra-%d", slot))
	}
	id, fp := r.goodRecord(t, "fifth", 5)
	b.post("/node-enrollments/"+id+":confirm", map[string]any{"fingerprint": fp, "name": "fifth"}).want(409, "node_limit_reached")
	r.env.Exec(t, `DELETE FROM ctrlz.nodes WHERE slot = 3`)
	var done struct {
		Slot int `json:"slot"`
	}
	b.post("/node-enrollments/"+id+":confirm", map[string]any{"fingerprint": fp, "name": "fifth"}).want(201, "").json(&done)
	if done.Slot != 3 {
		t.Fatalf("slot %d, want the freed 3", done.Slot)
	}
}

// TestRejectNodeEnrollment covers POST /node-enrollments/{id}:reject.
func TestRejectNodeEnrollment(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	b.post("/node-enrollments/"+uuid.NewString()+":reject", map[string]any{}).want(404, "not_found")

	var issued string
	r.env.Scan(t, `INSERT INTO ctrlz.node_enrollments (token_hash, expires_at) VALUES (sha256('\x02'), now() + interval '15 minutes') RETURNING id::text`, nil, &issued)
	b.post("/node-enrollments/"+issued+":reject", nil).want(204, "")
	var state string
	var rejected bool
	r.env.Scan(t, `SELECT state, rejected_at IS NOT NULL FROM ctrlz.node_enrollments WHERE id = $1`, []any{issued}, &state, &rejected)
	if state != "rejected" || !rejected {
		t.Fatalf("state %q rejected_at set %v", state, rejected)
	}
	b.post("/node-enrollments/"+issued+":reject", nil).want(409, "enrollment_state")

	// A pending record can be rejected, and an approved one cannot.
	pending, _ := r.goodRecord(t, "reject-me", 20)
	b.post("/node-enrollments/"+pending+":reject", nil).want(204, "")
	r.seedRealNodes(t)
	approved, fp := r.goodRecord(t, "approve-me", 21)
	b.post("/node-enrollments/"+approved+":confirm", map[string]any{"fingerprint": fp, "name": "ok"}).want(201, "")
	b.post("/node-enrollments/"+approved+":reject", nil).want(409, "enrollment_state")
	if got := r.auditCount(t, "node_enrollment.reject"); got != 2 {
		t.Fatalf("%d reject audit rows, want 2", got)
	}
}

func (r *rig) auditCount(t *testing.T, action string) int {
	t.Helper()
	return r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action = $1`, action)
}

// TestListNodeEnrollmentsPages: newest first, paged by cursor, and the record shows what the host said.
func TestListNodeEnrollmentsPages(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	_, fp1 := r.goodRecord(t, "page-1", 30)
	r.goodRecord(t, "page-2", 31)
	r.goodRecord(t, "page-3", 32)
	type page struct {
		Items []struct {
			ID             string `json:"id"`
			KeyFingerprint string `json:"key_fingerprint"`
		} `json:"items"`
		Next *string `json:"next_cursor"`
	}
	var p1, p2 page
	b.get("/node-enrollments?limit=2").want(200, "").json(&p1)
	if len(p1.Items) != 2 || p1.Next == nil {
		t.Fatalf("first page %+v", p1)
	}
	b.get("/node-enrollments?limit=2&cursor="+*p1.Next).want(200, "").json(&p2)
	if len(p2.Items) != 1 || p2.Next != nil || p2.Items[0].KeyFingerprint != fp1 {
		t.Fatalf("second page %+v, want the oldest record", p2)
	}
	b.get("/node-enrollments?cursor=%21%21").want(400, "bad_request")
	var raw map[string]any
	b.get("/node-enrollments?limit=1").want(200, "").json(&raw)
	row := raw["items"].([]any)[0].(map[string]any)
	for _, k := range []string{"hostname", "os_release", "node_version", "enrolled_from", "dns_bind_ip", "dns_advertised_ip", "proxy_bind_ip", "proxy_advertised_ip", "key_fingerprint"} {
		if _, ok := row[k]; !ok {
			t.Errorf("a pending record shows no %s: %v", k, row)
		}
	}
	for _, k := range []string{"token_hash", "csr_der", "cert_der", "spki_sha256"} {
		if _, ok := row[k]; ok {
			t.Errorf("the record shows %s", k)
		}
	}
}

// TestNodesList covers GET /nodes and GET /nodes/{id}.
func TestNodesList(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.seedRealNodes(t)
	r.env.Exec(t, `UPDATE ctrlz.nodes SET last_heartbeat_at = now(), applied_seq = 7, dns_hold = true,
  version_info = '{"node_version":"0.1.0","unbound_version":"1.19","catalog_version":12,"blob_major_max":1,"isolated":false,"quarantined":2,"qps":321,"cache_hit_permille":900,"surprise":{"a":1}}'
  WHERE id = $1`, seedNode1)
	r.env.Exec(t, `UPDATE ctrlz.nodes SET version_info = '{"qps":"fast","quarantined":-3}' WHERE id = $1`, seedNode2)

	type page struct {
		Items []struct {
			ID              string  `json:"id"`
			Slot            int     `json:"slot"`
			Status          string  `json:"status"`
			NodeVersion     string  `json:"node_version"`
			UnboundVersion  string  `json:"unbound_version"`
			CatalogVersion  string  `json:"catalog_version"`
			Qps             *int    `json:"qps"`
			Quarantined     *int    `json:"quarantined"`
			CacheHit        *int    `json:"cache_hit_permille"`
			AppliedSeq      int64   `json:"applied_seq"`
			Lag             int64   `json:"applied_seq_lag"`
			DNSHold         bool    `json:"dns_hold"`
			Peer            string  `json:"pair_peer_id"`
			KeyFingerprint  string  `json:"key_fingerprint"`
			LastHeartbeatAt *string `json:"last_heartbeat_at"`
			ProxyAdvertised string  `json:"proxy_advertised_ip"`
			PendingRequests int     `json:"pending_requests"`
		} `json:"items"`
		Next *string `json:"next_cursor"`
	}
	var head int64
	r.env.Scan(t, `SELECT COALESCE(max(seq), 0) FROM ctrlz.config_log`, nil, &head)
	wantLag := max(head-7, 0)
	var all page
	b.get("/nodes").want(200, "").json(&all)
	if len(all.Items) != 2 || all.Items[0].ID != seedNode1 || all.Items[1].ID != seedNode2 {
		t.Fatalf("list %+v", all)
	}
	n := all.Items[0]
	if n.Slot != 1 || n.Status != "active" || n.NodeVersion != "0.1.0" || n.UnboundVersion != "1.19" || n.CatalogVersion != "12" ||
		n.Qps == nil || *n.Qps != 321 || n.Quarantined == nil || *n.Quarantined != 2 || n.CacheHit == nil || *n.CacheHit != 900 ||
		n.AppliedSeq != 7 || n.Lag != wantLag || !n.DNSHold || n.Peer != seedNode2 || n.LastHeartbeatAt == nil || len(n.KeyFingerprint) != 64 || n.ProxyAdvertised != "93.184.216.101" {
		t.Fatalf("node 1 = %+v", n)
	}
	// A field the hub wrote with a value of another kind is left out and does not fail the page.
	if m := all.Items[1]; m.Qps != nil || m.Quarantined != nil || m.Peer != seedNode1 {
		t.Fatalf("node 2 = %+v", m)
	}
	var first, second page
	b.get("/nodes?limit=1").want(200, "").json(&first)
	if len(first.Items) != 1 || first.Next == nil {
		t.Fatalf("first page %+v", first)
	}
	b.get("/nodes?limit=1&cursor="+*first.Next).want(200, "").json(&second)
	if len(second.Items) != 1 || second.Items[0].ID != seedNode2 || second.Next != nil {
		t.Fatalf("second page %+v", second)
	}
	var one struct {
		ID string `json:"id"`
	}
	b.get("/nodes/"+seedNode2).want(200, "").json(&one)
	if one.ID != seedNode2 {
		t.Fatalf("get = %+v", one)
	}
	b.get("/nodes/"+uuid.NewString()).want(404, "not_found")
	b.get("/nodes/not-a-uuid").want(400, "bad_request")
}

// TestAddressesGivenUp covers GET /nodes/addresses-given-up (SC 8a.4): the old addresses of the audit rows of a
// removal or an edit, with the date from which giving them back is safe, minus what a node holds now.
func TestAddressesGivenUp(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.seedRealNodes(t)
	now := r.ck.now()
	audit := func(at time.Time, action, target, params string) {
		r.env.Exec(t, `INSERT INTO ctrlz.audit_log (at, action, target, params, entry_hash) VALUES ($1, $2, $3, $4::jsonb, '\x01')`, at, action, target, params)
	}
	gone := uuid.NewString()
	audit(now.Add(-48*time.Hour), "node.remove", "node:"+gone, `{"old_dns_ip":"93.184.230.1","old_proxy_ip":"93.184.230.2","name":"gone"}`)
	audit(now.Add(-24*time.Hour), "node.addresses_change", "node:"+seedNode1, `{"old_dns_ip":"93.184.231.1"}`)
	// Past its date, held again by a node, and rows that are not about addresses or hold nothing usable.
	audit(now.Add(-31*24*time.Hour), "node.remove", "node:"+uuid.NewString(), `{"old_dns_ip":"93.184.232.1"}`)
	audit(now.Add(-time.Hour), "node.remove", "node:"+uuid.NewString(), `{"old_dns_ip":"93.184.216.1"}`)
	audit(now.Add(-time.Hour), "node.remove", "node:"+uuid.NewString(), `{"old_dns_ip":"not an address","old_proxy_ip":"::ffff:1.2.3.4"}`)
	audit(now.Add(-time.Hour), "invite.create", "invite:"+uuid.NewString(), `{"old_dns_ip":"93.184.233.1"}`)

	var out struct {
		Items []struct {
			Address  string `json:"address"`
			Kind     string `json:"kind"`
			NodeID   string `json:"node_id"`
			NodeName string `json:"node_name"`
			Given    string `json:"given_up_at"`
			Safe     string `json:"safe_from"`
		} `json:"items"`
	}
	b.get("/nodes/addresses-given-up").want(200, "").json(&out)
	if len(out.Items) != 3 {
		t.Fatalf("items %+v", out.Items)
	}
	// Newest first: the edit, then the removal's two addresses.
	e := out.Items[0]
	if e.Address != "93.184.231.1" || e.Kind != "dns" || e.NodeID != seedNode1 || e.NodeName != "" {
		t.Errorf("edit %+v", e)
	}
	d, p := out.Items[1], out.Items[2]
	if d.Address != "93.184.230.1" || d.Kind != "dns" || d.NodeID != gone || d.NodeName != "gone" || p.Address != "93.184.230.2" || p.Kind != "proxy" {
		t.Errorf("removal %+v %+v", d, p)
	}
	given, err1 := time.Parse(time.RFC3339Nano, d.Given)
	safe, err2 := time.Parse(time.RFC3339Nano, d.Safe)
	if err1 != nil || err2 != nil || safe.Sub(given) != 30*24*time.Hour {
		t.Errorf("the wait is not 30 days: %v %v %v", err1, err2, safe.Sub(given))
	}
}

// TestNodeReports covers GET /nodes/{id}/reports (4.5): an empty `claims` list (D82 has no claim taken on an observation),
// and the learned rows the node_revoked job could not delete.
func TestNodeReports(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	b.get("/nodes/"+uuid.NewString()+"/reports").want(404, "not_found")

	var empty struct {
		Claims   []map[string]any `json:"claims"`
		KeptRows []map[string]any `json:"kept_rows"`
	}
	raw := b.get("/nodes/"+seedNode1+"/reports").want(200, "")
	raw.json(&empty)
	if len(empty.Claims) != 0 || len(empty.KeptRows) != 0 || !strings.Contains(string(raw.Body), `"claims":[]`) || !strings.Contains(string(raw.Body), `"kept_rows":[]`) {
		t.Fatalf("a node with no reports: %s", raw.Body)
	}

	// No claim is taken on a node's observation since D82 (the nodes send none), so `claims` stays empty for every node and every window,
	// whatever the window parameters say: they are accepted and bound nothing.
	type reports struct {
		Claims []struct {
			TenantID string `json:"tenant_id"`
		} `json:"claims"`
		KeptRows []struct {
			TenantID   string `json:"tenant_id"`
			EndpointID string `json:"endpoint_id"`
		} `json:"kept_rows"`
	}
	for _, q := range []string{"", "?from=" + r.ck.now().Add(-24*time.Hour).UTC().Format(time.RFC3339), "?to=" + r.ck.now().UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)} {
		for _, node := range []string{seedNode1, seedNode2} {
			var got reports
			raw := b.get("/nodes/"+node+"/reports"+q).want(200, "")
			raw.json(&got)
			if len(got.Claims) != 0 || !strings.Contains(string(raw.Body), `"claims":[]`) {
				t.Fatalf("node %s window %q lists claims: %s", node, q, raw.Body)
			}
		}
	}

	// The node_revoked job records the rows it kept; two jobs naming the node list a row once.
	ep, tn := uuid.NewString(), r.env.A.Tenant.String()
	prog := fmt.Sprintf(`{"kept":[{"tenant_id":%q,"endpoint_id":%q}]}`, tn, ep)
	r.env.Exec(t, `INSERT INTO ctrlz.admin_jobs (kind, params, state, progress) VALUES ('node_revoked', $1::jsonb, 'done', $2::jsonb)`, fmt.Sprintf(`{"node_ids":[%q]}`, seedNode1), prog)
	r.env.Exec(t, `INSERT INTO ctrlz.admin_jobs (kind, params, state, progress) VALUES ('node_revoked', $1::jsonb, 'queued', $2::jsonb)`, fmt.Sprintf(`{"node_ids":[%q,%q]}`, seedNode1, seedNode2), prog)
	var kept reports
	b.get("/nodes/"+seedNode1+"/reports").want(200, "").json(&kept)
	if len(kept.KeptRows) != 1 || kept.KeptRows[0].TenantID != tn || kept.KeptRows[0].EndpointID != ep {
		t.Fatalf("kept rows %+v", kept.KeptRows)
	}
	var none reports
	b.get("/nodes/"+seedNode2+"/reports").want(200, "").json(&none)
	if len(none.KeptRows) != 1 { // the second job names node 2 as well
		t.Fatalf("node 2 kept rows %+v", none.KeptRows)
	}
}

// TestKeptRowsOfOneNode: a node_revoked job covers every node it superseded, so the rows of the other nodes are not
// this node's report, and a list the worker cut (kept_total above the list) says so.
func TestKeptRowsOfOneNode(t *testing.T) {
	a, bn := uuid.New(), uuid.New()
	row := func(node uuid.UUID, n int) string {
		return fmt.Sprintf(`{"tenant_id":%q,"endpoint_id":%q,"node_id":%q}`, uuid.NewSHA1(uuid.Nil, []byte{byte(n)}), uuid.NewSHA1(uuid.Nil, []byte{byte(n), 1}), node)
	}
	doc := json.RawMessage(fmt.Sprintf(`{"kept":[%s,%s,%s],"kept_total":3}`, row(a, 1), row(bn, 2), row(a, 3)))
	rows, cut := keptRows([]json.RawMessage{doc}, a)
	if len(rows) != 2 || cut {
		t.Fatalf("node a: %d rows, truncated %v, want 2 and false", len(rows), cut)
	}
	rows, _ = keptRows([]json.RawMessage{doc}, bn)
	if len(rows) != 1 {
		t.Fatalf("node b: %d rows, want 1", len(rows))
	}
	short := json.RawMessage(fmt.Sprintf(`{"kept":[%s],"kept_total":900}`, row(a, 1)))
	if _, cut := keptRows([]json.RawMessage{short}, a); !cut {
		t.Fatal("a list shorter than kept_total was not reported as cut")
	}
}

// TestNodeRoutesNeedAFreshAdmin: every change of state asks for a code inside the fresh window (D88: two hours), and the reads do
// not.
func TestNodeRoutesNeedAFreshAdmin(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.env.Exec(t, `UPDATE ctrlz.admin_sessions SET totp_verified_at = now() - interval '3 hours'`)
	id := uuid.NewString()
	b.post("/node-enrollments", enrollBody).want(403, "totp_fresh_required")
	b.post("/node-enrollments/"+id+":confirm", map[string]any{"fingerprint": strings.Repeat("ab", 32), "name": "x"}).want(403, "totp_fresh_required")
	b.post("/node-enrollments/"+id+":reject", map[string]any{}).want(403, "totp_fresh_required")
	b.post("/node-enrollments/"+id+":source", map[string]any{"bound_ip": "203.0.113.77"}).want(403, "totp_fresh_required")
	b.get("/node-enrollments").want(200, "")
	b.get("/nodes").want(200, "")
	b.get("/nodes/addresses-given-up").want(200, "")
}

// SC 5.2b, Mixed versions: the confirmation refuses a record whose node_version is below the first D82 release, with node_outdated, and
// writes nothing; the same record with the version raised is confirmed, and the free pair the node sent is copied into the pending row.
func TestConfirmRefusesAnOutdatedNodeAndCopiesTheFreePair(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.seedRealNodes(t)
	nodes := func() int { return r.count(t, `SELECT count(*) FROM ctrlz.nodes`) }
	// A record is written once, so each version the host could report is a record of its own. No empty version is listed: Enroll
	// refuses a request without one (hubenroll.printable) and node_enrollments_node_version_form refuses the row, so such a record
	// cannot exist.
	for i, v := range []string{"1.10.0", "1.10.9", "dev", wire.MinFreeIPNodeVersion + "-rc1"} {
		id, fp := r.recordFree(t, fmt.Sprintf("outdated-%d", i), v, "10.0.0.5", fmt.Sprintf("93.184.217.%d", i+1), "10.0.0.6", fmt.Sprintf("93.184.217.%d", i+101), "", "")
		b.post("/node-enrollments/"+id+":confirm", map[string]any{"fingerprint": fp, "name": "frankfurt"}).want(409, "node_outdated")
		if nodes() != 2 {
			t.Fatalf("a node row was made for version %q", v)
		}
	}
	id, fp := r.recordFree(t, "current", wire.MinFreeIPNodeVersion, "10.0.0.5", "93.184.217.50", "10.0.0.6", "93.184.217.150", "10.0.0.7", "93.184.217.201")
	var done struct {
		NodeID string `json:"node_id"`
	}
	b.post("/node-enrollments/"+id+":confirm", map[string]any{"fingerprint": fp, "name": "frankfurt"}).want(201, "").json(&done)
	var fb, fa string
	var held bool
	r.env.Scan(t, `SELECT host(free_bind_ip), host(free_advertised_ip), role_held FROM ctrlz.nodes WHERE id = $1`, []any{done.NodeID}, &fb, &fa, &held)
	if fb != "10.0.0.7" || fa != "93.184.217.201" || !held {
		t.Fatalf("the pending row holds free pair %q %q, held %v", fb, fa, held)
	}
}

// A record whose free address has had another role is refused by name, and writes nothing. (A pair that repeats one of the record's own
// addresses cannot reach the route: node_enrollments_free_differs refuses the record itself, and nodeadmin.CheckFreePair is tested alone.)
func TestConfirmRefusesAFreePairThatCrossesRoles(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.seedRealNodes(t)
	id, fp := r.recordFree(t, "crossed", wire.MinFreeIPNodeVersion, "10.0.0.5", "93.184.217.1", "10.0.0.6", "93.184.217.101", "10.0.0.7", "93.184.216.1") // the dns address of a seeded node: another role
	b.post("/node-enrollments/"+id+":confirm", map[string]any{"fingerprint": fp, "name": "frankfurt"}).want(409, "address_reused")
	if r.count(t, `SELECT count(*) FROM ctrlz.nodes`) != 2 {
		t.Fatal("a refused confirmation made a node")
	}
}

// The install command names the advertised DNS_IP of every node that is not revoked as --fleet-dns-ips (p6-ops 9.6, T-561), so a new node's
// host can be refused when its resolver is one of them. A pending node and a host that awaits its entry count (the host runs), a revoked node and a rejected record do not, and the proxy and
// bind addresses of the fleet are no part of it.
func TestInstallCommandCarriesTheFleetDNSIPs(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.seedRealNodes(t) // the two seeded nodes: 93.184.216.1 and 93.184.216.2
	r.addNode(t, 3, "pending", "93.184.216.3", "93.184.216.103", "fleet-pending")
	r.addNode(t, 4, "revoked", "93.184.216.4", "93.184.216.104", "fleet-revoked")
	// A host that has enrolled and waits for its fingerprint entry has no nodes row yet and runs the node all the same (O11b-r1-1); a record
	// the admin rejected names no running host.
	r.record(t, "fleet-awaiting", "10.0.0.7", "93.184.217.7", "10.0.0.8", "93.184.217.107")
	rejected, _ := r.record(t, "fleet-rejected", "10.0.0.9", "93.184.217.9", "10.0.0.10", "93.184.217.109")
	r.env.Exec(t, `UPDATE ctrlz.node_enrollments SET state = 'rejected' WHERE id = $1`, rejected)
	r.withInstall(t)
	var out struct {
		Command string `json:"install_command"`
	}
	b.post("/node-enrollments", enrollBody).want(201, "").json(&out)
	if !strings.HasSuffix(out.Command, " --fleet-dns-ips 93.184.216.1,93.184.216.2,93.184.216.3,93.184.217.7") {
		t.Fatalf("the command does not end with the fleet of the three nodes in use and the host awaiting its entry: %q", out.Command)
	}
	if strings.Contains(out.Command, "93.184.216.4") || strings.Contains(out.Command, "93.184.216.10") || strings.Contains(out.Command, "93.184.217.9") ||
		strings.Contains(out.Command, "93.184.217.107") {
		t.Fatalf("a revoked node, a rejected record or a proxy address is in the fleet: %q", out.Command)
	}
}
