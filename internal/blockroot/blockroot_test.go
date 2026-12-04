package blockroot_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/blockroot"
)

func rootDER(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "Ctrl Z Block Page 01020304"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, MaxPathLen: 1}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestRenderGivesTheThreeFilesOfOneRoot(t *testing.T) {
	der := rootDER(t)
	tenant := uuid.New()
	crt, err := blockroot.Render(blockroot.CRT, tenant, der)
	if err != nil || !bytes.Equal(crt.Data, der) || !strings.HasSuffix(crt.Name, ".crt") {
		t.Fatalf("crt: %v %+v", err, crt)
	}
	p, err := blockroot.Render(blockroot.PEM, tenant, der)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(p.Data)
	if blk == nil || blk.Type != "CERTIFICATE" || !bytes.Equal(blk.Bytes, der) {
		t.Fatalf("pem does not hold the DER")
	}
	m, err := blockroot.Render(blockroot.MobileConfig, tenant, der)
	if err != nil || !strings.Contains(string(m.Data), "com.apple.security.root") {
		t.Fatalf("mobileconfig: %v", err)
	}
	// The identifiers are the account's: another tenant's profile does not replace this one on a device.
	other, _ := blockroot.Render(blockroot.MobileConfig, uuid.New(), der)
	if bytes.Equal(m.Data, other.Data) {
		t.Fatalf("two accounts got one profile")
	}
	if _, err := blockroot.Render("exe", tenant, der); !errors.Is(err, blockroot.ErrFormat) {
		t.Fatalf("an unknown format: %v", err)
	}
}
