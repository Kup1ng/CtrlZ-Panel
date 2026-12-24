package catalog

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// The two text forms of a key, each one line. The prefix says which half it is, so a private key pasted where a public one is
// expected is refused by name and not by length.
const (
	privPrefix = "ctrlz-catalog-key1 "
	pubPrefix  = "ctrlz-catalog-pub1 "
)

// Signer holds the catalog key (/etc/ctrlz/backup/sign.key, root, 0600).
//
// The key is a secret.Bytes because an ed25519.PrivateKey is a byte slice: a
// field of that type prints as numbers on %v of the Signer.
type Signer struct{ priv secret.Bytes }

func newSigner(priv ed25519.PrivateKey) *Signer {
	defer clear(priv)
	return &Signer{priv: secret.NewBytes(priv)}
}

func (s *Signer) key() ed25519.PrivateKey { return ed25519.PrivateKey(s.priv.Reveal()) }

// GenerateKey makes a catalog key from r (crypto/rand in production).
func GenerateKey(r io.Reader) (*Signer, error) {
	_, priv, err := ed25519.GenerateKey(r)
	if err != nil {
		return nil, err
	}
	return newSigner(priv), nil
}

// ParseSigner reads the text of sign.key.
func ParseSigner(text []byte) (*Signer, error) {
	s := strings.TrimSpace(string(text))
	if !strings.HasPrefix(s, privPrefix) {
		return nil, errors.New("catalog: the signing key file is not a catalog key")
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, privPrefix))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("catalog: the signing key file does not decode")
	}
	return newSigner(ed25519.NewKeyFromSeed(seed)), nil
}

// Text is the content of sign.key.
func (s *Signer) Text() []byte {
	return []byte(privPrefix + base64.StdEncoding.EncodeToString(s.key().Seed()) + "\n")
}

// Public is the public half.
func (s *Signer) Public() ed25519.PublicKey { return s.key().Public().(ed25519.PublicKey) }

// PublicText is the public half as the owner keeps it in verify.pub, and as a key line carries it (base64 only).
func (s *Signer) PublicText() string {
	return pubPrefix + base64.StdEncoding.EncodeToString(s.Public())
}

// PublicBase64 is the public half as a key line names it.
func (s *Signer) PublicBase64() string { return base64.StdEncoding.EncodeToString(s.Public()) }

// ParsePublicKey reads the base64 text of a public half.
func ParsePublicKey(b64 string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("catalog: not an Ed25519 public key")
	}
	return ed25519.PublicKey(b), nil
}

// Sign fills a line's signature.
func (s *Signer) Sign(l Line) (Line, error) {
	msg, err := l.signedBytes()
	if err != nil {
		return Line{}, err
	}
	l.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(s.key(), msg))
	return l, nil
}

// ParseVerifyKeys reads verify.pub: every public half the owner was given, oldest first, one per line, comments allowed (9.4).
func ParseVerifyKeys(text []byte) ([]ed25519.PublicKey, error) {
	var out []ed25519.PublicKey
	sc := bufio.NewScanner(bytes.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, pubPrefix) {
			return nil, errors.New("catalog: verify.pub holds a line that is not a public catalog key")
		}
		k, err := ParsePublicKey(strings.TrimPrefix(line, pubPrefix))
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, errors.New("catalog: verify.pub holds no key")
	}
	return out, nil
}
