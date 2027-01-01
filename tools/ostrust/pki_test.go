package main

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubctl"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/tools/ostrust/nodeleaf"
)

// The names a leaf must be refused for are the ones the hub really excludes. Mutations: the claim host, the admin host or
// the zone left out of excludedNames, so a case would be about a name the product does not protect.
func TestTheToolExcludesWhatTheHubExcludes(t *testing.T) {
	b := &hubctl.ConfigBuilder{Now: time.Now}
	row := store.HubConfigRead{DNSZone: zoneHost, PanelHost: panelHost, AdminHost: adminHost}
	want := append(b.Zones(row), b.WebHosts(row)...)
	got := excludedNames()
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("the tool excludes %v, the hub %v", got, want)
	}
}

// Go's verifier is not a client of any system: this holds that each case is about one thing only, so that a client's
// refusal means what the verdict says. Mutations: the expired leaf minted now; a leaf minted for another name than its
// host; age 0, so the expired leaf starts before its issuers; a forged leaf of another shape than its case names (a
// wildcard under the zone, which the old constraints already refused; an IP leaf with a DNS name; a common-name case with
// a SAN name, which no client would then read from the common name; a common name without its trailing dot); the root not
// sent by its listener.
func TestEachLeafOfARunIsWrongInOneWayAtMost(t *testing.T) {
	now := time.Now()
	m, err := issue(now)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(m.rootDER)
	if err != nil {
		t.Fatal(err)
	}
	inter, err := x509.ParseCertificate(m.interDER)
	if err != nil {
		t.Fatal(err)
	}
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	inters.AddCert(inter)
	// The names and addresses of each chain that is not a node's for the case's own name.
	forged := map[string]struct {
		cn  string
		dns []string
		ips []string
	}{
		viaWildcard:      {"*.ostrust.test", []string{"*.ostrust.test"}, nil},
		viaIP:            {"127.0.0.1", nil, []string{"127.0.0.1"}},
		viaCNExact:       {panelHost, nil, nil},
		viaCNWildcard:    {"*.ostrust.test", nil, nil},
		viaCNTrailingDot: {panelHost + ".", nil, nil},
		viaCNIP:          {"127.0.0.1", nil, nil},
		viaTrailingDot:   {panelHost + ".", []string{panelHost + "."}, nil},
	}
	for _, c := range cases() {
		chain, ok := m.other[c.via]
		if c.via == viaMain {
			chain, ok = m.leaves[c.host]
		}
		if !ok {
			t.Fatalf("case %s: no chain", c.id)
		}
		want := [][]byte{inter.Raw}
		if c.via == viaRootSent {
			want = append(want, root.Raw)
		}
		if !slices.EqualFunc(chain.Certificate[1:], want, bytes.Equal) {
			t.Fatalf("%s: the leaf is followed by %d certificates, want %d", c.id, len(chain.Certificate)-1, len(want))
		}
		leaf, err := x509.ParseCertificate(chain.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		// The honest chains are what a client is asked to take or to refuse as a node's, so they are held to the one
		// description whole. Catches: a leaf this tool builds by its own hand again, with a field the checks below do not read.
		if c.via == viaMain {
			if got := nodeleaf.Describe(c.host, []*x509.Certificate{leaf, inter}); !slices.Equal(got, nodeleaf.Form()) {
				t.Errorf("%s: the leaf has not the form of a node's:\n%s", c.id, strings.Join(got, "\n"))
			}
		}
		shape, isForged := forged[c.via]
		if !isForged {
			// The shape of a node's leaf (Node internal/blockpage/leaf.go).
			shape.cn, shape.dns = c.host, []string{c.host}
		}
		var ips []string
		for _, ip := range leaf.IPAddresses {
			ips = append(ips, ip.String())
		}
		if !slices.Equal(leaf.DNSNames, shape.dns) || !slices.Equal(ips, shape.ips) || leaf.Subject.CommonName != shape.cn ||
			leaf.IsCA || !leaf.BasicConstraintsValid || leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
			!slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) {
			t.Errorf("%s: names %v, addresses %v, common name %q", c.id, leaf.DNSNames, ips, leaf.Subject.CommonName)
		}
		if d := leaf.NotAfter.Sub(leaf.NotBefore); d != nodeleaf.Life+nodeleaf.Backdate {
			t.Errorf("%s: the leaf lives %s", c.id, d)
		}
		if err := leaf.CheckSignatureFrom(inter); err != nil {
			t.Errorf("%s: not signed by the intermediate: %v", c.id, err)
		}
		// Every leaf lies inside the life of its issuers, the expired one too.
		if leaf.NotBefore.Before(inter.NotBefore) || inter.NotBefore.Before(root.NotBefore) || leaf.NotAfter.After(inter.NotAfter) {
			t.Errorf("%s: outside the life of its issuers", c.id)
		}
		_, err = leaf.Verify(x509.VerifyOptions{DNSName: c.host, Roots: roots, Intermediates: inters, CurrentTime: now})
		var invalid x509.CertificateInvalidError
		reason := x509.InvalidReason(-1)
		if errors.As(err, &invalid) {
			reason = invalid.Reason
		}
		switch {
		case c.host == blockedHost:
			if err != nil {
				t.Errorf("%s: does not verify: %v", c.id, err)
			}
		case c.host == expiredHost:
			if reason != x509.Expired {
				t.Errorf("%s: %v, not expired", c.id, err)
			}
		case c.phase == phaseLimit:
			if err == nil {
				t.Errorf("%s: Go takes it too", c.id)
			}
		case reason != x509.CANotAuthorizedForThisName:
			t.Errorf("%s: %v, not refused by the name constraints", c.id, err)
		}
	}
	var names []string
	for _, f := range m.files {
		names = append(names, f.Name)
	}
	// The scripts read these names.
	if !slices.Equal(names, []string{"ctrlz-block-root.crt", "ctrlz-block-root.pem", "ctrlz-block-root.mobileconfig"}) {
		t.Errorf("the files of a run are %v", names)
	}
	block, _ := pem.Decode(m.files[1].Data)
	if block == nil || !slices.Equal(block.Bytes, m.rootDER) || !slices.Equal(m.files[0].Data, m.rootDER) {
		t.Error("the .crt or the .pem is not the root of the run")
	}
}
