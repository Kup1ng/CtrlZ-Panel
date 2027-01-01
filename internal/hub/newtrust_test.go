package hub_test

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubpki"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// `ctrlz rotate hub-identity` writes a new set of trust keys and restarts the hub over the same database (p7-admin-ops 9.4). The
// hub then has to take the new set everywhere by itself: the node_ca row of the old CA is retired and the admin told, the zone CA
// is issued again as one of another key, and the leaf nodes dial shows the new pin and chains to the new node CA. Mutations:
// EnsureNodeRow keeping the row of another CA; EnsureZone reusing a row of another key or saying same_key for it; the pin of the
// new set being of a key other than hub_tls_key.
func TestHubOverNewTrustKeys(t *testing.T) {
	first := newHarness(t)
	first.db.mu.Lock()
	first.db.zones.DNSZone = "dns.example.ir"
	first.db.mu.Unlock()
	if err := first.hub.CAs.EnsureZone(context.Background()); err != nil {
		t.Fatal(err)
	}
	oldPin, err := first.hub.Leaf.Pin()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := hubpki.NewTrustKeys(rand.Reader, first.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	// The restarted hub finds the rows the first one left.
	second := newHarnessMod(t, func(db *fakeDB) {
		first.db.mu.Lock()
		defer first.db.mu.Unlock()
		db.zones = first.db.zones
		for kind, rows := range first.db.cas {
			for _, r := range rows {
				c := *r
				db.cas[kind] = append(db.cas[kind], &c)
			}
		}
	}, func(d *hub.Deps) {
		d.NodeCAKeyPEM, d.NodeCAPEM = keys.NodeCAKey, keys.NodeCAPEM
		d.HubKeyPEM, d.ZoneKeyPEM = keys.HubTLSKey, keys.ZoneCAKey
	})

	second.db.mu.Lock()
	nodeRows, zoneRows := second.db.cas["node_ca"], second.db.cas["zone_ca"]
	jobs, kinds := append([]string(nil), second.db.jobs...), append([]store.HubAlertKind(nil), second.db.kinds...)
	second.db.mu.Unlock()
	if len(nodeRows) != 2 || !nodeRows[0].retired || nodeRows[1].retired || nodeRows[1].row.ChainPEM != string(second.hub.CA.PEM()) {
		t.Fatalf("node_ca rows %d: the old CA is not retired for the new one", len(nodeRows))
	}
	if last := zoneRows[len(zoneRows)-1]; last.retired || !zoneRows[len(zoneRows)-2].retired || last.row.ChainPEM == zoneRows[len(zoneRows)-2].row.ChainPEM {
		t.Fatalf("the zone CA of the old key stayed in force")
	}
	if len(jobs) != 1 || jobs[0] != "new_key" {
		t.Errorf("queued jobs %v: the users of the private zone CA are told to replace it", jobs)
	}
	var sawNode, sawZone bool
	for _, k := range kinds {
		sawNode = sawNode || k == store.HubAlertNodeCAChanged
		sawZone = sawZone || k == store.HubAlertZoneCAReissued
	}
	if !sawNode || !sawZone {
		t.Errorf("alerts %v", kinds)
	}

	// What a node sees: the leaf with the new pin, under the new node CA and no longer under the old one.
	newRoots := x509.NewCertPool()
	if !newRoots.AppendCertsFromPEM(keys.NodeCAPEM) {
		t.Fatal("the new node CA does not parse")
	}
	c, err := tls.Dial("tcp", second.addr, &tls.Config{RootCAs: newRoots, ServerName: "localhost", MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatalf("the leaf does not chain to the new node CA: %v", err)
	}
	defer c.Close()
	got := sha256sum(c.ConnectionState().PeerCertificates[0].RawSubjectPublicKeyInfo)
	if string(got) != string(keys.HubPin) || string(got) == string(oldPin) {
		t.Fatal("the hub does not show the key of the new set")
	}
	if _, err := tls.Dial("tcp", second.addr, &tls.Config{RootCAs: first.roots, ServerName: "localhost", MinVersion: tls.VersionTLS13}); err == nil {
		t.Fatal("the leaf still chains to the old node CA")
	}
}
