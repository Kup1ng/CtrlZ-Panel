package hubpki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// The one place of this package that hands out private keys, and only new ones: `ctrlz rotate hub-identity` makes the hub's trust
// keys again after the old ones may have been read (a stolen panel server). An install makes the same set with openssl
// (scripts/gen-secrets.sh), so each field is in the form its secret file holds, and LoadNodeCA and ParseKey read it as they read
// the installed one.

// NodeCALife is the life of the node CA certificate, the ten years of gen-secrets.sh.
const NodeCALife = 3650 * 24 * time.Hour

// blockRootLen is the length of block_root_key, the `openssl rand 32` of gen-secrets.sh.
const blockRootLen = 32

// TrustKeys is a new set of what the hub holds to be the panel: to its nodes and to the devices that installed one of its roots.
type TrustKeys struct {
	NodeCAKey secret.Bytes // node_ca_key
	NodeCAPEM []byte       // node_ca_pem, the certificate; public
	HubTLSKey secret.Bytes // hub_tls_key
	ZoneCAKey secret.Bytes // zone_ca_key
	BlockRoot secret.Bytes // block_root_key
	// HubPin is the SHA-256 of the SubjectPublicKeyInfo of HubTLSKey: what a new install command carries and nodes pin.
	HubPin []byte
}

// Wipe zeroes the private keys.
func (k TrustKeys) Wipe() {
	k.NodeCAKey.Wipe()
	k.HubTLSKey.Wipe()
	k.ZoneCAKey.Wipe()
	k.BlockRoot.Wipe()
}

// NewTrustKeys makes a set that shares nothing with an earlier one: three ECDSA P-256 keys in PKCS#8 PEM (what openssl genpkey
// writes), the node CA's own certificate (path length 0, signs certificates and lists, ten years) and 32 random bytes for the
// block page roots.
func NewTrustKeys(r io.Reader, now time.Time) (TrustKeys, error) {
	var out TrustKeys
	newKey := func() (*ecdsa.PrivateKey, secret.Bytes, error) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), r)
		if err != nil {
			return nil, secret.Bytes{}, fmt.Errorf("hubpki: making a key: %w", err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return nil, secret.Bytes{}, fmt.Errorf("hubpki: encoding a key: %w", err)
		}
		defer clear(der)
		return k, secret.TakeBytes(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
	}
	ca, caPEM, err := newKey()
	if err != nil {
		return out, err
	}
	out.NodeCAKey = caPEM
	serial, err := randSerial(r)
	if err != nil {
		return out, fmt.Errorf("hubpki: a serial: %w", err)
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "Ctrl Z node CA"},
		NotBefore:    now.Add(-backdate), NotAfter: now.Add(NodeCALife),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(r, tpl, tpl, &ca.PublicKey, ca)
	if err != nil {
		return out, fmt.Errorf("hubpki: the node CA: %w", err)
	}
	out.NodeCAPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	leaf, leafPEM, err := newKey()
	if err != nil {
		return out, err
	}
	out.HubTLSKey = leafPEM
	if out.HubPin, err = SPKISHA256(&leaf.PublicKey); err != nil {
		return out, err
	}
	if _, out.ZoneCAKey, err = newKey(); err != nil {
		return out, err
	}
	block := make([]byte, blockRootLen)
	if _, err := io.ReadFull(r, block); err != nil {
		return out, fmt.Errorf("hubpki: the block page root key: %w", err)
	}
	out.BlockRoot = secret.TakeBytes(block)
	return out, nil
}
