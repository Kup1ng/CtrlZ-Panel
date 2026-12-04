package hubingest

import (
	"crypto/ecdh"
	"crypto/x509"
	"encoding/pem"
	"errors"
)

// ParseSpoolKey reads the PKCS #8 PEM of an X25519 key, which is how gen-secrets.sh writes spool_key, and returns the raw 32 bytes the
// spool package works with. An empty file is no key (spool_key_prev when no rotation is going on): it returns nil and no error, so the
// caller can tell it from a file that is not a key.
func ParseSpoolKey(raw []byte) ([]byte, error) {
	if len(trimSpace(raw)) == 0 {
		return nil, nil
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return nil, errors.New("hubingest: the spool key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, errors.New("hubingest: the spool key is not PKCS #8")
	}
	priv, ok := k.(*ecdh.PrivateKey)
	if !ok || priv.Curve() != ecdh.X25519() {
		return nil, errors.New("hubingest: the spool key is not an X25519 key")
	}
	return priv.Bytes(), nil
}

func trimSpace(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\n' || b[0] == '\r' || b[0] == '\t') {
		b = b[1:]
	}
	for len(b) > 0 && (b[len(b)-1] == ' ' || b[len(b)-1] == '\n' || b[len(b)-1] == '\r' || b[len(b)-1] == '\t') {
		b = b[:len(b)-1]
	}
	return b
}
