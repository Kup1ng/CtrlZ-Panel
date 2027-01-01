package hubctl_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubblock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubctl"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// What a stolen node holds is the key that Send seals to it. This test takes that key as the node would and signs, with it, leaves for every
// name our own web hosts are on: none may verify under the account's root (p4b-proxy 10.3). The claim page's verify.<domain> is a sibling of
// panel.<domain> and under none of the other excluded names.
//
// Mutations: ClaimHost dropped from WebHosts verifies the leaf for verify.example.ir in every case; only the requested hosts excluded
// verifies every leaf of the installed case and the old panel host's of the moving case; a list in NodeConfig.panel_hostnames that the
// intermediate does not exclude fails the last check, which is the node's own requirement.
func TestAnIntermediateCannotSignForAnyHostOfOurOwn(t *testing.T) {
	const zone = "dns.example.ir"
	for _, tc := range []struct {
		name  string
		hosts func(*store.HubConfigRead)
		// installed are the hosts of the hub's own variables, as `ctrlz install` wrote them.
		installedPanel, installedAdmin string
		ours                           []string
	}{
		{
			name:  "requested in the panel",
			hosts: func(r *store.HubConfigRead) { r.PanelHost, r.AdminHost = "panel.example.ir", "admin.example.ir" },
			ours:  []string{"panel.example.ir", "verify.example.ir", "admin.example.ir"},
		},
		{
			name:           "named only by the install",
			hosts:          func(*store.HubConfigRead) {},
			installedPanel: "panel.example.ir", installedAdmin: "admin.example.ir",
			ours: []string{"panel.example.ir", "verify.example.ir", "admin.example.ir"},
		},
		{
			name: "moving to another host",
			hosts: func(r *store.HubConfigRead) {
				r.PanelHost, r.AppliedPanelHost = "cp.example.ir", "panel.example.ir"
				r.AdminHost, r.AppliedAdminHost = "boss.example.ir", "admin.example.ir"
			},
			ours: []string{"panel.example.ir", "verify.example.ir", "cp.example.ir", "verify.cp.example.ir", "admin.example.ir", "boss.example.ir"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, free{}, func(c *hubctl.Config) {
				c.Config = &hubctl.ConfigBuilder{Now: time.Now, PanelHost: tc.installedPanel, AdminHost: tc.installedAdmin}
			})
			n := newNode(t)
			w.active(n)
			w.st.mu.Lock()
			r := w.st.reads[n.id]
			r.DNSZone = zone
			tc.hosts(&r)
			w.st.reads[n.id] = r
			w.st.mu.Unlock()
			done := w.open(n)
			n.in <- heartbeat(0)

			auth, err := hubblock.New(make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			tenant := uuid.New()
			root, err := auth.IssueRoot(tenant, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			var cfg *hubv1.NodeConfig
			for cfg == nil {
				cfg = next(t, n).GetNodeConfig()
			}
			sender := &hubctl.BlockKeySender{Server: w.srv, Auth: auth, Now: time.Now}
			if err := sender.Send(context.Background(), n.id, tenant, root.DER); err != nil {
				t.Fatal(err)
			}
			var cb *hubv1.CertBundle
			for cb == nil {
				if m := next(t, n).GetCertBundle(); m != nil && m.Use == hubv1.CertUse_CERT_USE_BLOCK_INTERMEDIATE {
					cb = m
				}
			}

			kem, err := hpke.NewDHKEMPrivateKey(mustECDH(t, n.key))
			if err != nil {
				t.Fatal(err)
			}
			keyDER, err := hpke.Open(kem, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(hubctl.SealInfo), cb.WrappedKey)
			if err != nil {
				t.Fatalf("the node cannot open its block key: %v", err)
			}
			parsed, err := x509.ParsePKCS8PrivateKey(keyDER)
			if err != nil {
				t.Fatal(err)
			}
			blk, _ := pem.Decode(cb.ChainPem)
			if blk == nil {
				t.Fatal("no certificate in the chain")
			}
			im, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			rootCert, err := x509.ParseCertificate(root.DER)
			if err != nil {
				t.Fatal(err)
			}
			roots, inters := x509.NewCertPool(), x509.NewCertPool()
			roots.AddCert(rootCert)
			inters.AddCert(im)
			verifies := func(name string) error {
				leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(9), DNSNames: []string{name},
					NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
					ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, im, &leafKey.PublicKey, parsed)
				if err != nil {
					t.Fatal(err)
				}
				leaf, err := x509.ParseCertificate(der)
				if err != nil {
					t.Fatal(err)
				}
				_, err = leaf.Verify(x509.VerifyOptions{DNSName: name, Roots: roots, Intermediates: inters})
				return err
			}
			// The control: a blocked name verifies, so a refusal below is the name constraint and nothing else about the chain.
			if err := verifies("blocked.example.com"); err != nil {
				t.Fatalf("a leaf for a blocked name does not verify: %v", err)
			}
			for _, name := range tc.ours {
				if verifies(name) == nil {
					t.Errorf("a leaf for %s, a host of our own, verifies under the intermediate the node holds", name)
				}
			}

			// The node requires every zone and panel hostname of its config excluded, and answers each of these truly.
			for _, h := range tc.ours {
				if !slices.Contains(cfg.PanelHostnames, h) {
					t.Errorf("the node is not told of %s: %v", h, cfg.PanelHostnames)
				}
			}
			for _, h := range append(slices.Clone(cfg.Zones), cfg.PanelHostnames...) {
				if !slices.Contains(im.ExcludedDNSDomains, h) {
					t.Errorf("the node would refuse its key: %s is not excluded (%v)", h, im.ExcludedDNSDomains)
				}
			}
			n.peer.cancel()
			<-done
		})
	}
}
