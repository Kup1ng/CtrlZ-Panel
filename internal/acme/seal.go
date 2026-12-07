package acme

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/x509"
	"encoding/pem"
	"errors"
)

// acme_key is an X25519 key (3.3). The account keys and the EAB HMAC are sealed to its public half with the HPKE of
// P4 4.3 (RFC 9180, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM, single shot), under the info string below.
// The worker holds the private half, because it must open an account key to sign with it; the admin holds the public half
// alone, so a stored value cannot be read back through the admin.
//
// This is not internal/intakeseal: that package seals the key of a certificate to an intake key under its own info
// strings, and a value sealed here must never open there or the other way round.
const sealInfo = "ctrlz-acme-v1"

// ErrSealKey is the error for an acme_key that is not an X25519 key in PKCS #8 PEM.
var ErrSealKey = errors.New("acme: acme_key is not an X25519 key in PEM")

// ErrOpen is the error of a sealed value that does not open under the present acme_key: the key was replaced, or the
// bytes are damaged. For an account it means the account is lost (5.2).
var ErrOpen = errors.New("acme: the sealed value does not open")

// Sealer seals and opens under acme_key.
type Sealer struct {
	priv hpke.PrivateKey
}

// NewSealer reads acme_key (the PEM of the PKCS #8 private key).
func NewSealer(privPEM []byte) (*Sealer, error) {
	b, _ := pem.Decode(privPEM)
	if b == nil || b.Type != "PRIVATE KEY" {
		return nil, ErrSealKey
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, ErrSealKey
	}
	priv, ok := k.(*ecdh.PrivateKey)
	if !ok || priv.Curve() != ecdh.X25519() {
		return nil, ErrSealKey
	}
	hk, err := hpke.NewDHKEMPrivateKey(priv)
	if err != nil {
		return nil, ErrSealKey
	}
	return &Sealer{priv: hk}, nil
}

// Seal encrypts to the public half of acme_key. Each call uses a fresh ephemeral key.
func (s *Sealer) Seal(plaintext []byte) ([]byte, error) {
	return hpke.Seal(s.priv.PublicKey(), hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(sealInfo), plaintext)
}

// Open decrypts a value Seal made.
func (s *Sealer) Open(sealed []byte) ([]byte, error) {
	out, err := hpke.Open(s.priv, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(sealInfo), sealed)
	if err != nil {
		return nil, ErrOpen
	}
	return out, nil
}

// PublicSealer is the admin's half of the sealer: it holds the public half of acme_key and can seal, never open (3.3). The
// admin writes the EAB HMAC of a CA with it, and nothing the admin holds reads that value back.
type PublicSealer struct {
	pub hpke.PublicKey
}

// NewPublicSealer reads the PKIX PEM of the public half of acme_key.
func NewPublicSealer(pubPEM []byte) (*PublicSealer, error) {
	b, _ := pem.Decode(pubPEM)
	if b == nil || b.Type != "PUBLIC KEY" {
		return nil, ErrSealKey
	}
	k, err := x509.ParsePKIXPublicKey(b.Bytes)
	if err != nil {
		return nil, ErrSealKey
	}
	pub, ok := k.(*ecdh.PublicKey)
	if !ok || pub.Curve() != ecdh.X25519() {
		return nil, ErrSealKey
	}
	hk, err := hpke.NewDHKEMPublicKey(pub)
	if err != nil {
		return nil, ErrSealKey
	}
	return &PublicSealer{pub: hk}, nil
}

// Seal encrypts to the public half; a value it makes opens under Sealer.Open of the matching private key.
func (s *PublicSealer) Seal(plaintext []byte) ([]byte, error) {
	return hpke.Seal(s.pub, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(sealInfo), plaintext)
}
