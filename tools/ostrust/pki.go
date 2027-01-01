package main

// The certificates of one run. The root and the intermediate are the product's own (internal/hub/hubblock), with the
// exclusions the hub gives an account's intermediate, and the files of the root are the panel's (internal/blockroot).
//
// The leaf alone is not: a node mints it, in the Node repository (internal/blockpage/leaf.go), which this module cannot
// import. nodeleaf.Mint is its likeness, held to one description of the form that the lab also holds a real node's leaf to.
// The forged leaves are the shapes a stolen node may choose instead: it holds an intermediate's key, so the subject and the
// names are whatever it likes.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/blockroot"
	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubblock"
	"github.com/Kup1ng/CtrlZ-Panel/tools/ostrust/nodeleaf"
)

// The names of the run, all under .test, which no registry hands out. The blocked names are outside everything the
// intermediate excludes; the rest are the panel's, the admin's and the zone of a made-up installation.
const (
	blockedHost = "blocked-site.test"
	expiredHost = "expired-site.test"
	panelHost   = "panel.ostrust.test"
	adminHost   = "admin.ostrust.test"
	zoneHost    = "dns.ostrust.test"
	underZone   = "name.dns.ostrust.test"
	// wildcardName is inside no subtree of the panel, admin or zone host and matches each of them.
	wildcardName = "*.ostrust.test"
	// ipHost is where the run's server listens, so a leaf for it stands for a leaf for any address of ours.
	ipHost = "127.0.0.1"
)

// age is how long ago the root and the intermediate were made. An expired leaf has to lie wholly inside the life of its
// issuers, or a client could refuse it for their dates and the case would prove nothing about the leaf.
const age = 48 * time.Hour

// verifyHost is the claim link's name, which the hub excludes beside each panel host.
func verifyHost() string { return certcheck.ClaimHost(panelHost) }

// excludedNames is what hubctl.BlockKeySender.Send excludes: the live zones and the web hosts, the claim host among them.
// It is written out here because hubctl links the password hasher, which a tool has no business to; a test holds this list
// to hubctl's own.
func excludedNames() []string { return []string{zoneHost, panelHost, verifyHost(), adminHost} }

// The listeners of a run. The main one serves the leaf of the name a client asks for. Each of the others serves one chain
// whatever it is asked: it is for a case whose leaf is not the one that name has, and a client that visits an address
// sends no name at all.
const (
	viaMain     = ""
	viaWildcard = "wildcard"
	viaIP       = "ip"
	// viaRootSent sends the root after the leaf and the intermediate, as whoever holds the root's certificate can: a system
	// that lost the root but kept trusting that certificate shows it only then.
	viaRootSent = "root-sent"
	// viaCNExact is the plainest forged leaf: no SAN at all, the excluded host as the common name. OpenSSL holds a common
	// name that looks like a host name to the constraints; the LibreSSL of macOS's curl does not.
	viaCNExact = "cn-exact"
	// The other forms that a constraint check does not cover (p4b-proxy 10.3).
	viaCNWildcard    = "cn-wildcard"
	viaCNTrailingDot = "cn-trailing-dot"
	viaCNIP          = "cn-ip"
	viaTrailingDot   = "trailing-dot"
)

// material is what a run serves and writes. It holds private keys in memory and is never written out or printed.
type material struct {
	rootDER  []byte
	interDER []byte
	files    []blockroot.File
	// leaves is the chain of each name, leaf first and then the intermediate, as a node sends it.
	leaves map[string]*tls.Certificate
	// other is the chain of each listener but the main one.
	other map[string]*tls.Certificate
}

// issue makes the certificates of one run at now.
func issue(now time.Time) (material, error) {
	secretKey := make([]byte, 32)
	if _, err := rand.Read(secretKey); err != nil {
		return material{}, fmt.Errorf("random: %w", err)
	}
	auth, err := hubblock.New(secretKey)
	clear(secretKey)
	if err != nil {
		return material{}, err
	}
	tenant := uuid.New()
	root, err := auth.IssueRoot(tenant, now.Add(-age))
	if err != nil {
		return material{}, err
	}
	im, err := auth.IssueIntermediate(tenant, root.DER, excludedNames(), now.Add(-age))
	if err != nil {
		return material{}, err
	}
	inter, err := x509.ParseCertificate(im.DER)
	if err != nil {
		return material{}, fmt.Errorf("intermediate: %w", err)
	}
	m := material{rootDER: root.DER, interDER: im.DER, leaves: map[string]*tls.Certificate{}, other: map[string]*tls.Certificate{}}
	for _, f := range []blockroot.Format{blockroot.CRT, blockroot.PEM, blockroot.MobileConfig} {
		file, err := blockroot.Render(f, tenant, root.DER)
		if err != nil {
			return material{}, err
		}
		m.files = append(m.files, file)
	}
	// One key for every leaf, as on a node.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return material{}, fmt.Errorf("leaf key: %w", err)
	}
	mint := func(l nodeleaf.Shape, at time.Time) (*tls.Certificate, error) {
		return nodeleaf.Mint(l, at, inter, im.Key, key)
	}
	for _, name := range []string{blockedHost, expiredHost, panelHost, adminHost, verifyHost(), zoneHost, underZone} {
		at := now
		if name == expiredHost {
			// Its whole life is over: it ended one backdate ago.
			at = now.Add(-nodeleaf.Life - nodeleaf.Backdate)
		}
		if m.leaves[name], err = mint(nodeleaf.Named(name), at); err != nil {
			return material{}, err
		}
	}
	for via, shape := range map[string]nodeleaf.Shape{
		viaWildcard: nodeleaf.Named(wildcardName),
		viaIP:       {CN: ipHost, IPs: []net.IP{net.IPv4(127, 0, 0, 1)}},
		// No SAN at all in the common-name forms, so that a client that falls back to the common name reads it there.
		viaCNExact:       {CN: panelHost},
		viaCNWildcard:    {CN: wildcardName},
		viaCNTrailingDot: {CN: panelHost + "."},
		viaCNIP:          {CN: ipHost},
		viaTrailingDot:   nodeleaf.Named(panelHost + "."),
	} {
		if m.other[via], err = mint(shape, now); err != nil {
			return material{}, err
		}
	}
	sent := *m.leaves[blockedHost]
	sent.Certificate = append(slices.Clone(sent.Certificate), root.DER)
	m.other[viaRootSent] = &sent
	return m, nil
}
