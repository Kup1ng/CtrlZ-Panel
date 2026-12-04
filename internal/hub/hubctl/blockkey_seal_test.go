package hubctl_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/hpke"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"log/slog"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubblock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubctl"
)

// T-208 (1), the hub's half of "no key file on the node": what the hub seals into the CertBundle of a block intermediate is the key of
// that intermediate and never the account's root key, only the node's own key opens it, and neither the key nor block_root_key reaches a
// log line. If Send sealed the root's key (the easy mistake: both are P-256 keys one call apart) a stolen node would sign for ten
// years under a root that people have installed, so the test compares the sealed key with the public keys of both certificates of the
// chain, and then signs a leaf with it to show the chain verifies under the root and no wider than the intermediate allows.
func TestTheSealedBlockKeyIsTheIntermediatesAndNeverTheRoots(t *testing.T) {
	sink := &logSink{}
	w := newWorld(t, free{}, func(c *hubctl.Config) {
		c.Log = slog.New(slog.NewTextHandler(sink, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	n := newNode(t)
	w.active(n)
	done := w.open(n)
	n.in <- heartbeat(0)

	secret := bytes.Repeat([]byte{7}, 32)
	auth, err := hubblock.New(secret)
	if err != nil {
		t.Fatal(err)
	}
	tenant := uuid.New()
	now := time.Now()
	root, err := auth.IssueRoot(tenant, now)
	if err != nil {
		t.Fatal(err)
	}
	for got := false; !got; {
		got = next(t, n).GetNodeConfig() != nil
	}
	sender := &hubctl.BlockKeySender{Server: w.srv, Auth: auth, Now: time.Now}
	if err := sender.Send(context.Background(), n.id, tenant, root.DER); err != nil {
		t.Fatalf("an active node: %v", err)
	}
	var cb *hubv1.CertBundle
	for cb == nil {
		if m := next(t, n).GetCertBundle(); m != nil && m.Use == hubv1.CertUse_CERT_USE_BLOCK_INTERMEDIATE {
			cb = m
		}
	}

	// Only the node's own key opens it.
	stranger := newNode(t)
	if k, err := hpke.NewDHKEMPrivateKey(mustECDH(t, stranger.key)); err != nil {
		t.Fatal(err)
	} else if _, err := hpke.Open(k, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(hubctl.SealInfo), cb.WrappedKey); err == nil {
		t.Fatal("another node's key opened a block intermediate")
	}
	kem, err := hpke.NewDHKEMPrivateKey(mustECDH(t, n.key))
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := hpke.Open(kem, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(hubctl.SealInfo), cb.WrappedKey)
	if err != nil {
		t.Fatalf("the node cannot open its block key: %v", err)
	}
	// ParsePKCS8PrivateKey refuses trailing bytes, so what was sealed is one key and nothing else.
	parsed, err := x509.ParsePKCS8PrivateKey(keyDER)
	if err != nil {
		t.Fatalf("the sealed bytes are not one PKCS#8 key: %v", err)
	}
	sealedKey, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("the sealed key is a %T", parsed)
	}

	// The chain is the intermediate then the root, and the sealed key belongs to the first and not to the second.
	var chain []*x509.Certificate
	for rest := cb.ChainPem; ; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, c)
	}
	if len(chain) != 2 {
		t.Fatalf("the chain holds %d certificates, want the intermediate and the root", len(chain))
	}
	im, rootCert := chain[0], chain[1]
	if !bytes.Equal(rootCert.Raw, root.DER) {
		t.Fatal("the second certificate is not the account's root")
	}
	if !sealedKey.PublicKey.Equal(im.PublicKey) {
		t.Fatal("the sealed key is not the key of the intermediate in the chain")
	}
	if sealedKey.PublicKey.Equal(rootCert.PublicKey) {
		t.Fatal("the root's own key was sealed to the node")
	}
	if !im.IsCA || !im.MaxPathLenZero || im.NotAfter.After(rootCert.NotAfter) || im.NotAfter.Sub(now) > 8*24*time.Hour {
		t.Fatalf("the intermediate is a CA %v, path length zero %v, ends %s", im.IsCA, im.MaxPathLenZero, im.NotAfter)
	}

	// Signing with the sealed key gives a leaf the root accepts for a blocked name.
	signLeaf := func(name string) error {
		leafKey, err := ecdsa.GenerateKey(sealedKey.Curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tpl := &x509.Certificate{SerialNumber: big.NewInt(42), DNSNames: []string{name}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
		der, err := x509.CreateCertificate(rand.Reader, tpl, im, &leafKey.PublicKey, sealedKey)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		roots, inter := x509.NewCertPool(), x509.NewCertPool()
		roots.AddCert(rootCert)
		inter.AddCert(im)
		_, err = leaf.Verify(x509.VerifyOptions{DNSName: name, Roots: roots, Intermediates: inter, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		return err
	}
	if err := signLeaf("blocked.example.org"); err != nil {
		t.Fatalf("a leaf signed with the sealed key does not verify under the root: %v", err)
	}

	// Nothing the node was sent carries the key in the clear, and nothing in the log carries the key, its scalar or the secret
	// block_root_key in any of the forms a log line could have: hex, base64, URL base64, the PEM of the key.
	if bytes.Contains(cb.WrappedKey, keyDER) || bytes.Contains(cb.ChainPem, keyDER) {
		t.Fatal("the key is in the clear in the bundle")
	}
	scalar := sealedKey.D.Bytes()
	var needles []string
	for name, b := range map[string][]byte{"key": keyDER, "scalar": scalar, "block_root_key": secret} {
		needles = append(needles, name+"|"+hex.EncodeToString(b), name+"|"+base64.StdEncoding.EncodeToString(b), name+"|"+base64.RawStdEncoding.EncodeToString(b),
			name+"|"+base64.URLEncoding.EncodeToString(b), name+"|"+base64.RawURLEncoding.EncodeToString(b))
	}
	needles = append(needles, "pem|"+string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})))
	out := sink.String()
	for _, nd := range needles {
		name, text, _ := strings.Cut(nd, "|")
		if len(text) >= 16 && strings.Contains(out, text) {
			t.Errorf("the log holds the %s", name)
		}
	}
	n.peer.cancel()
	<-done
}
