// Package trust holds the Panel's side of the root of trust (p6-ops 4.1, 4.2, 3.3): the formats of
// the key and root files, the construction of a first root and of a rotation (run on the offline
// machine by `ctrlz root`), and the installation of a rotation on the panel host (run by
// `ctrlz-host root install`). The checks themselves are shared/manifest's: a root is judged by
// manifest.VerifyRoot here exactly as a node judges it, so what this package accepts is what every
// node will accept, and nothing here decides trust on its own.
//
// Nothing in this package reads the environment or the clock: the directory and the time are given.
package trust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// Files of the trust directory (p6-ops 3.3).
const (
	RootFile        = "root.json"
	RootsDir        = "roots"
	CatalogKeysFile = "catalog-keys.json"
)

// The lives of a root and of each grant (p6-ops 4.1). A rotation starts every one of them again.
const (
	RootYears    = 3
	BundleYears  = 3
	PolicyYears  = 1
	CatalogYears = 1
	// RootThreshold is the number of root keys that must sign a root or a bundle (p6-ops 4.1).
	RootThreshold = 2
)

const (
	// MaxChainItem is the size a node accepts for one item of NodeConfig.root_chain (p6-ops 7.4: 16 KiB of
	// marshalled Envelope). A rotation that is larger could be installed here and never reach a node.
	MaxChainItem = 16 << 10
	// MaxChainItems is how many versions the hub sends (p6-ops 4.2 step 3).
	MaxChainItems = 16

	maxRootFile = 1 << 20
	maxKeyFile  = 8 << 10
	// maxEnvelopeFile bounds the protojson of one root envelope (a manifest is larger, see ReadManifestFile): base64 and the field names make it about a third larger than
	// the marshalled message, so twice MaxChainItem is a bound that never refuses a good file.
	maxEnvelopeFile = 2 * MaxChainItem
)

var (
	ErrKeyFile     = errors.New("trust: not a single Ed25519 key in PEM form")
	ErrFileTooBig  = errors.New("trust: file over its limit")
	ErrNotRootEnv  = errors.New("trust: the envelope is not a root")
	ErrChainItem   = errors.New("trust: the envelope is over the size a node accepts for one item of root_chain")
	ErrLabKey      = errors.New("trust: the root holds a key of the lab test root")
	ErrEnvelopeKey = errors.New("trust: a signing key is neither a key of the old root nor of the new one")
)

// KeyIDHex is the key id of pub as it is written in files and on screen: the hex of manifest.KeyID.
func KeyIDHex(pub ed25519.PublicKey) string { return hex.EncodeToString(manifest.KeyID(pub)) }

// MarshalPrivate writes priv as an unencrypted PKCS#8 PEM, the form `openssl genpkey -algorithm ed25519`
// writes and scripts/gen-secrets.sh keeps for policy_key. The caller decides where it goes and with which mode.
func MarshalPrivate(priv ed25519.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParsePrivate reads what MarshalPrivate writes, and what openssl writes for the same algorithm.
// Exactly one block and nothing after it: a file with a second key in it would be signed with by
// the first and read as the second by someone else.
func ParsePrivate(b []byte) (ed25519.PrivateKey, error) {
	blk, ok := singleBlock(b, "PRIVATE KEY")
	if !ok {
		return nil, ErrKeyFile
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, ErrKeyFile
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, ErrKeyFile
	}
	return priv, nil
}

// MarshalPublic writes pub as the SubjectPublicKeyInfo PEM that `openssl pkey -pubout` writes, so the
// public half a script made and the one this package makes are the same bytes.
func MarshalPublic(pub ed25519.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// ParsePublic reads one SubjectPublicKeyInfo PEM holding an Ed25519 key.
func ParsePublic(b []byte) (ed25519.PublicKey, error) {
	blk, ok := singleBlock(b, "PUBLIC KEY")
	if !ok {
		return nil, ErrKeyFile
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, ErrKeyFile
	}
	pub, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, ErrKeyFile
	}
	return pub, nil
}

func singleBlock(b []byte, typ string) (*pem.Block, bool) {
	blk, rest := pem.Decode(b)
	if blk == nil || blk.Type != typ || len(bytes.TrimSpace(rest)) != 0 {
		return nil, false
	}
	return blk, true
}

// PublicOf is the public half of a private key read from a file.
func PublicOf(priv ed25519.PrivateKey) ed25519.PublicKey {
	return priv.Public().(ed25519.PublicKey)
}

// EncodeRoot is the root.json form: protojson of the Root, which is what the hub serves and every
// install command pins by hash.
func EncodeRoot(r *signv1.Root) ([]byte, error) {
	b, err := protojson.MarshalOptions{Multiline: true}.Marshal(r)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// DecodeRoot reads a root.json. Unknown fields are refused: a root a newer tool wrote that this one
// does not fully understand must not be installed on a half reading.
func DecodeRoot(b []byte) (*signv1.Root, error) {
	if len(b) > maxRootFile {
		return nil, ErrFileTooBig
	}
	r := &signv1.Root{}
	if err := (protojson.UnmarshalOptions{}).Unmarshal(b, r); err != nil {
		return nil, errors.New("trust: root.json does not decode")
	}
	return r, nil
}

// EncodeEnvelope and DecodeEnvelope are the form of a rotation file and of roots/<n>.json: protojson
// of an Envelope of type manifest.TypeRoot.
func EncodeEnvelope(e *signv1.Envelope) ([]byte, error) {
	b, err := protojson.MarshalOptions{Multiline: true}.Marshal(e)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// DecodeEnvelope reads the protojson of an envelope.
func DecodeEnvelope(b []byte) (*signv1.Envelope, error) {
	if len(b) > maxEnvelopeFile {
		return nil, ErrFileTooBig
	}
	return decodeEnvelope(b)
}

// DecodeManifestEnvelope reads the envelope of a signed bundle manifest (entry 1 of an archive). It has its own bound: a manifest
// names every file of its bundle, so one of a few hundred packages is far over what a root envelope may be, and the bundle the signing
// command made and the archive reader took would be refused afterwards.
func DecodeManifestEnvelope(b []byte) (*signv1.Envelope, error) {
	if len(b) > manifest.MaxArchiveManifest {
		return nil, ErrFileTooBig
	}
	return decodeEnvelope(b)
}

// decodeEnvelope is DecodeEnvelope with no bound of its own: its callers have bounded b.
func decodeEnvelope(b []byte) (*signv1.Envelope, error) {
	e := &signv1.Envelope{}
	if err := (protojson.UnmarshalOptions{}).Unmarshal(b, e); err != nil {
		return nil, errors.New("trust: the file is not an envelope")
	}
	return e, nil
}

// rootOf returns the Root an envelope carries, or an error. It does NOT verify anything: callers
// that act on the result have run manifest.VerifyRoot already.
func rootOf(e *signv1.Envelope) (*signv1.Root, error) {
	if e.GetPayloadType() != manifest.TypeRoot {
		return nil, ErrNotRootEnv
	}
	r := &signv1.Root{}
	if err := proto.Unmarshal(e.GetPayload(), r); err != nil {
		return nil, ErrNotRootEnv
	}
	return r, nil
}

// chainItem is the marshalled Envelope of NodeConfig.root_chain (p6-ops 7.4), checked against the size
// a node accepts.
func chainItem(e *signv1.Envelope) ([]byte, error) {
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(e)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxChainItem {
		return nil, fmt.Errorf("%w (%d bytes)", ErrChainItem, len(b))
	}
	return b, nil
}
