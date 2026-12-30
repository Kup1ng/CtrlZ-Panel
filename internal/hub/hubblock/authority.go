// Package hubblock is the hub's part of the branded block page certificates (docs/specs/p4b-proxy.md 10.3, 11).
//
// One root per account: with one root for all, any account could write a block rule for a bank's name and show its own page and
// form under that name, over valid HTTPS, to the users of every other account that installed the root. So each account's root is
// derived from block_root_key and the tenant id, signs short-lived intermediates that go to the nodes of the account's pairs, and
// a node mints a leaf for a blocked name under the intermediate of the account that blocked it.
//
// What is kept where: block_root_key is a secret of the hub and nowhere else. The key of a root is derived at each use and stored
// nowhere; its certificate is a column of block_roots. The key of an intermediate is made per issue, sealed to one node and
// dropped. Nothing here logs a key, a tenant id or a name.
package hubblock

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// The numbers of 10.3.
const (
	// RootLife is the life of an account's root: ten years, since it is installed by hand.
	RootLife = 10 * 365 * 24 * time.Hour
	// IntermediateLife is the life of an intermediate: a node holds at most seven days of signing power, and a revoked node gets no more.
	IntermediateLife = 7 * 24 * time.Hour
	// backdate keeps a certificate valid for a node whose clock is a little behind. The node accepts an intermediate for at most 8
	// days from its not_before, so the hour and the seven days stay inside that.
	backdate = time.Hour

	rootInfo  = "ctrlz-block-root-v1"
	epochInfo = "ctrlz-block-root-epoch-v1"
)

// ErrKey is returned for a block_root_key that is not 32 bytes: the hub starts without the feature then, and never with a weak key.
var ErrKey = errors.New("hubblock: block_root_key is not 32 bytes")

// ErrRoot is returned when a stored root certificate is not the root of this key and tenant: the intermediate would not chain.
var ErrRoot = errors.New("hubblock: the stored root is not the root of this account under the present key")

// Authority derives and uses the roots. It holds the secret and no state.
type Authority struct {
	// secret is block_root_key. Every account's root key comes out of it, so it does not print, whatever holds this value.
	secret secret.Bytes
}

// New makes an Authority over block_root_key (32 random bytes). The slice is copied.
func New(key []byte) (*Authority, error) {
	if len(key) != 32 {
		return nil, ErrKey
	}
	return &Authority{secret: secret.NewBytes(key)}, nil
}

// Epoch is block_root_epoch: 8 bytes of the same HKDF with its own info and no tenant. A new block_root_key makes a new epoch, and
// each node drops the intermediates of the old one at once (10.3).
func (a *Authority) Epoch() []byte {
	k, err := hkdf.Key(sha256.New, a.secret.Reveal(), nil, epochInfo, 8)
	if err != nil {
		return nil // 8 bytes is far below the limit of HKDF-SHA256: unreachable
	}
	return k
}

// rootKey is the P-256 private key of an account's root: HKDF-SHA256 of the secret with the info (the fixed text, the tenant id and a
// counter byte), 32 bytes as the scalar. The counter moves on while the 32 bytes are not a valid scalar (zero, or not below the
// order of the curve), which happens with a probability near 2^-32 and so, in practice, not at all.
func (a *Authority) rootKey(tenant uuid.UUID) (*ecdsa.PrivateKey, error) {
	for ctr := 0; ctr < 256; ctr++ {
		info := rootInfo + string(tenant[:]) + string([]byte{byte(ctr)})
		scalar, err := hkdf.Key(sha256.New, a.secret.Reveal(), nil, info, 32)
		if err != nil {
			return nil, err
		}
		key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar)
		clear(scalar)
		if err == nil {
			return key, nil
		}
	}
	return nil, errors.New("hubblock: no valid scalar for the root key")
}

// spki is the SHA-256 of the DER SubjectPublicKeyInfo of a key, the digest block_roots keeps.
func spki(pub *ecdsa.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	return sum[:], nil
}

// RootSPKI is the digest of the public key an account's root has under this secret: what a row's spki_sha256 is compared with at
// the hub's start, to find the rows of another block_root_key (10.3, rotation).
func (a *Authority) RootSPKI(tenant uuid.UUID) ([]byte, error) {
	k, err := a.rootKey(tenant)
	if err != nil {
		return nil, err
	}
	return spki(&k.PublicKey)
}

// Root is an account's root certificate.
type Root struct {
	DER                 []byte
	SPKI                []byte
	NotBefore, NotAfter time.Time
}

func randSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

// IssueRoot makes the root certificate of an account: ECDSA P-256, ten years, CA, pathlen 1, EKU serverAuth, and the subject
// "Ctrl Z Block Page <8 hex of the SPKI hash>", so a person who looks at the installed certificate can tell two of ours apart.
func (a *Authority) IssueRoot(tenant uuid.UUID, now time.Time) (Root, error) {
	key, err := a.rootKey(tenant)
	if err != nil {
		return Root{}, err
	}
	sum, err := spki(&key.PublicKey)
	if err != nil {
		return Root{}, err
	}
	sn, err := randSerial()
	if err != nil {
		return Root{}, err
	}
	t := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: "Ctrl Z Block Page " + hex.EncodeToString(sum[:4])},
		NotBefore:             now.Add(-backdate).UTC().Truncate(time.Second),
		NotAfter:              now.Add(RootLife).UTC().Truncate(time.Second),
		KeyUsage:              x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		return Root{}, fmt.Errorf("hubblock: root: %w", err)
	}
	return Root{DER: der, SPKI: sum, NotBefore: t.NotBefore, NotAfter: t.NotAfter}, nil
}

// Intermediate is a short-lived signing certificate and the key made for it. The key is the caller's to seal for one node and drop:
// it is generated per issue and never stored.
type Intermediate struct {
	DER []byte
	// Key is never encoded: the fields of an ecdsa.PrivateKey are exported, so slog's JSON handler, or any json.Marshal
	// of this value, would write the private scalar out. fmt prints the field as an address.
	Key       *ecdsa.PrivateKey `json:"-"`
	NotBefore time.Time
	NotAfter  time.Time
}

// wildcardParent is the name under which a wildcard could stand for host, or empty where none may be excluded: a public suffix
// (excluding "co.ir" would take the block page from every name under it) or a single label, under which OpenSSL and curl take no
// wildcard (they want two dots). A host that lies directly under a public suffix of two labels or more therefore stays open to
// "*.<suffix>" in a client that does not know the list (10.3).
func wildcardParent(host string) string {
	_, parent, _ := strings.Cut(host, ".")
	if !strings.Contains(parent, ".") || certcheck.IsPublicSuffix(parent) {
		return ""
	}
	return parent
}

// IssueIntermediate signs one intermediate for an account under its stored root (rootDER). It is a CA with pathlen 0, serverAuth
// alone, and critical name constraints that exclude every name the panel and the nodes live on (the live zones, the panel and admin
// hosts, the parent of each where wildcardParent gives one, and everything under each of those) and every IP range, so a leaf of
// it cannot stand in for our own names or addresses by a name in its SAN (the forms no name constraint covers: 10.3). A root that
// is not the root of this account under the present secret is refused (ErrRoot): the chain would not verify.
func (a *Authority) IssueIntermediate(tenant uuid.UUID, rootDER []byte, excluded []string, now time.Time) (Intermediate, error) {
	rootKey, err := a.rootKey(tenant)
	if err != nil {
		return Intermediate{}, err
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return Intermediate{}, ErrRoot
	}
	if pub, ok := root.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&rootKey.PublicKey) || !root.IsCA || now.After(root.NotAfter) {
		return Intermediate{}, ErrRoot
	}
	var ex []string
	for _, h := range excluded {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h == "" {
			continue
		}
		ex = append(ex, h, "."+h)
		// The parent too: a wildcard lies inside no subtree of the host it matches. "*.ctrl-z.org" is neither
		// "panel.ctrl-z.org" nor under it, so OpenSSL took such a leaf of a stolen node for the panel. A wildcard stands for one
		// label, so the immediate parent is enough.
		if parent := wildcardParent(h); parent != "" {
			ex = append(ex, parent, "."+parent)
		}
	}
	slices.Sort(ex)
	ex = slices.Compact(ex)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Intermediate{}, err
	}
	sn, err := randSerial()
	if err != nil {
		return Intermediate{}, err
	}
	// Not past the root, whatever the clock says.
	end := now.Add(IntermediateLife)
	if end.After(root.NotAfter) {
		end = root.NotAfter
	}
	t := &x509.Certificate{
		SerialNumber:                sn,
		Subject:                     pkix.Name{CommonName: "Ctrl Z Block Page Intermediate " + hex.EncodeToString(sn.Bytes()[:4])},
		NotBefore:                   now.Add(-backdate).UTC().Truncate(time.Second),
		NotAfter:                    end.UTC().Truncate(time.Second),
		KeyUsage:                    x509.KeyUsageCertSign,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		PermittedDNSDomainsCritical: true,
		ExcludedDNSDomains:          ex,
		ExcludedIPRanges: []*net.IPNet{
			{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
			{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, t, root, &key.PublicKey, rootKey)
	if err != nil {
		return Intermediate{}, fmt.Errorf("hubblock: intermediate: %w", err)
	}
	return Intermediate{DER: der, Key: key, NotBefore: t.NotBefore, NotAfter: t.NotAfter}, nil
}
