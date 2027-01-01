package trust

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"time"

	"google.golang.org/protobuf/proto"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// parts is what a root is made of. NewRoot and Rotate both build the root through it, so a first root
// and a rotated one have one shape, which is the shape manifest.VerifyRoot and every node's reading of
// it were written for.
type parts struct {
	version         uint64
	now             time.Time
	threshold       uint32
	bundleThreshold uint32
	root            []ed25519.PublicKey
	policy          []ed25519.PublicKey
	catalog         []ed25519.PublicKey
	allowLab        bool
}

func buildRoot(p parts) (*signv1.Root, error) {
	if p.threshold == 0 || p.bundleThreshold == 0 {
		return nil, errors.New("trust: a threshold of 0 is no threshold")
	}
	if int(p.threshold) > len(p.root) || int(p.bundleThreshold) > len(p.root) {
		return nil, fmt.Errorf("trust: a threshold of %d cannot be met by %d root keys", max(p.threshold, p.bundleThreshold), len(p.root))
	}
	if len(p.policy) == 0 {
		return nil, errors.New("trust: the root needs at least one policy key")
	}
	r := &signv1.Root{
		Version:   p.version,
		ExpiresAt: p.now.AddDate(RootYears, 0, 0).Unix(),
		Threshold: p.threshold,
	}
	seen := map[string]string{}
	add := func(role string, pubs []ed25519.PublicKey) ([][]byte, error) {
		var ids [][]byte
		for _, pub := range pubs {
			if len(pub) != ed25519.PublicKeySize {
				return nil, errors.New("trust: a public key is not 32 bytes")
			}
			id := manifest.KeyID(pub)
			// One key in two roles would let the holder of a root key sign as the online role, or the online key
			// stand in for a root key: the roles are separate people and separate machines (p6-ops 4.1).
			if prev, dup := seen[string(id)]; dup {
				return nil, fmt.Errorf("trust: key %s is given twice (as %s and as %s); every key has one role", hex.EncodeToString(id), prev, role)
			}
			seen[string(id)] = role
			r.Keys = append(r.Keys, &signv1.PublicKey{KeyId: id, Ed25519: append([]byte(nil), pub...)})
			ids = append(ids, id)
		}
		return ids, nil
	}
	rootIDs, err := add("a root key", p.root)
	if err != nil {
		return nil, err
	}
	policyIDs, err := add("a policy key", p.policy)
	if err != nil {
		return nil, err
	}
	catalogIDs, err := add("a catalog key", p.catalog)
	if err != nil {
		return nil, err
	}
	r.RootKeyIds = rootIDs
	r.Roles = append(r.Roles, &signv1.RoleGrant{Role: signv1.Role_ROLE_POLICY, KeyIds: policyIDs, Threshold: 1, ExpiresAt: p.now.AddDate(PolicyYears, 0, 0).Unix()})
	if len(catalogIDs) > 0 {
		r.Roles = append(r.Roles, &signv1.RoleGrant{Role: signv1.Role_ROLE_CATALOG, KeyIds: catalogIDs, Threshold: 1, ExpiresAt: p.now.AddDate(CatalogYears, 0, 0).Unix()})
	}
	// SC 13: a bundle grant holds root keys only, so code is signed by the offline keys and by nothing online.
	r.Roles = append(r.Roles, &signv1.RoleGrant{Role: signv1.Role_ROLE_BUNDLE, KeyIds: rootIDs, Threshold: p.bundleThreshold, ExpiresAt: p.now.AddDate(BundleYears, 0, 0).Unix()})
	if err := CheckNotLab(r, p.allowLab); err != nil {
		return nil, err
	}
	return r, nil
}

// InitInput is what `ctrlz root init` has: the three root keys it just made and the public halves
// of the online keys (p6-ops 4.2 step 1).
type InitInput struct {
	Now         time.Time
	RootPubs    []ed25519.PublicKey
	PolicyPubs  []ed25519.PublicKey
	CatalogPubs []ed25519.PublicKey
	AllowLab    bool
}

// NewRoot makes version 1: three root keys at threshold 2, the policy grant, the catalog grant when
// catalog keys are given (a first real root carries it, p6-ops 4.2 step 1) and the bundle grant.
func NewRoot(in InitInput) (*signv1.Root, error) {
	if len(in.RootPubs) != 3 {
		return nil, errors.New("trust: a root has three root keys")
	}
	return buildRoot(parts{
		version: 1, now: in.Now, threshold: RootThreshold, bundleThreshold: RootThreshold,
		root: in.RootPubs, policy: in.PolicyPubs, catalog: in.CatalogPubs, allowLab: in.AllowLab,
	})
}

// Replacement swaps one root key of the old root for a new one (--replace-root OLD_ID=NEW_PUB).
type Replacement struct {
	OldID string // hex key id of a root key of the old root
	New   ed25519.PublicKey
}

// RotateInput is `ctrlz root rotate`. Signers are the private keys the operator gives with --key:
// the old root's threshold of them, and, when a root key is replaced, the new key too, because
// manifest.VerifyRoot also asks the new root's own threshold to have signed (a typo in the new key
// set must not lock the root out for good).
type RotateInput struct {
	Old         *signv1.Root
	Signers     SigningKeys
	PolicyPubs  []ed25519.PublicKey // the whole new list; empty keeps the old
	CatalogPubs []ed25519.PublicKey // the whole new list; empty keeps the old
	Replace     []Replacement
	Now         time.Time
	AllowLab    bool
}

// SigningKeys is a list of private keys that does not print. An ed25519.PrivateKey is a byte slice, so a plain list of
// them prints as the keys on %v. It takes a []ed25519.PrivateKey by assignment. The methods are reached when the list or
// the RotateInput is printed, and not when either is an unexported field of another value.
type SigningKeys []ed25519.PrivateKey

const redactedKeys = "trust.SigningKeys{redacted}"

// Format implements fmt.Formatter for every verb.
func (SigningKeys) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redactedKeys)) }

// LogValue implements slog.LogValuer.
func (SigningKeys) LogValue() slog.Value { return slog.StringValue(redactedKeys) }

// MarshalJSON implements json.Marshaler.
func (SigningKeys) MarshalJSON() ([]byte, error) { return []byte(`"` + redactedKeys + `"`), nil }

// Rotation is the result: the signed envelope, the root it carries and what changed per grant.
type Rotation struct {
	Envelope *signv1.Envelope
	Root     *signv1.Root
	Diff     []GrantDiff
}

// Rotate builds version old+1, signs it and proves it with manifest.VerifyRoot against the old root
// before it returns, so a tool run that gets this far has made an envelope the nodes will take.
func Rotate(in RotateInput) (*Rotation, error) {
	old := in.Old
	if old == nil {
		return nil, errors.New("trust: no old root")
	}
	pubOf := map[string]ed25519.PublicKey{}
	for _, k := range old.Keys {
		pubOf[string(k.KeyId)] = k.Ed25519
	}
	keysOf := func(ids [][]byte) ([]ed25519.PublicKey, error) {
		var out []ed25519.PublicKey
		for _, id := range ids {
			p, ok := pubOf[string(id)]
			if !ok {
				return nil, errors.New("trust: the old root names a key it does not list")
			}
			out = append(out, p)
		}
		return out, nil
	}
	oldRoot, err := keysOf(old.RootKeyIds)
	if err != nil {
		return nil, err
	}
	newRoot := append([]ed25519.PublicKey(nil), oldRoot...)
	replaced := map[string]bool{}
	for _, rp := range in.Replace {
		id, err := hex.DecodeString(rp.OldID)
		if err != nil || len(id) != 16 {
			return nil, errors.New("trust: --replace-root wants the 32 hex characters of a key id")
		}
		idx := -1
		for i, p := range newRoot {
			if bytes.Equal(manifest.KeyID(p), id) {
				idx = i
			}
		}
		if idx < 0 || replaced[string(id)] {
			return nil, fmt.Errorf("trust: %s is not a root key of the old root, or is replaced twice", rp.OldID)
		}
		if _, exists := pubOf[string(manifest.KeyID(rp.New))]; exists {
			return nil, errors.New("trust: the new root key is a key the old root already holds")
		}
		replaced[string(id)] = true
		newRoot[idx] = rp.New
	}

	grant := func(role signv1.Role) *signv1.RoleGrant {
		for _, g := range old.Roles {
			if g.Role == role {
				return g
			}
		}
		return nil
	}
	keep := func(role signv1.Role, given []ed25519.PublicKey) ([]ed25519.PublicKey, error) {
		if len(given) > 0 {
			return given, nil
		}
		if g := grant(role); g != nil {
			return keysOf(g.KeyIds)
		}
		return nil, nil
	}
	policy, err := keep(signv1.Role_ROLE_POLICY, in.PolicyPubs)
	if err != nil {
		return nil, err
	}
	catalog, err := keep(signv1.Role_ROLE_CATALOG, in.CatalogPubs)
	if err != nil {
		return nil, err
	}
	// A rotation never lowers a threshold: a smaller one is a decision to take with the keys at hand, in a new
	// tool run, and not a side effect of replacing a key.
	bundleThreshold := old.Threshold
	if g := grant(signv1.Role_ROLE_BUNDLE); g != nil && g.Threshold > bundleThreshold {
		bundleThreshold = g.Threshold
	}
	next, err := buildRoot(parts{
		version: old.Version + 1, now: in.Now, threshold: old.Threshold, bundleThreshold: bundleThreshold,
		root: newRoot, policy: policy, catalog: catalog, allowLab: in.AllowLab,
	})
	if err != nil {
		return nil, err
	}
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(next)
	if err != nil {
		return nil, err
	}
	env := &signv1.Envelope{PayloadType: manifest.TypeRoot, Payload: payload}
	allowed := map[string]bool{}
	for _, id := range old.RootKeyIds {
		allowed[string(id)] = true
	}
	for _, id := range next.RootKeyIds {
		allowed[string(id)] = true
	}
	if err := sign(env, in.Signers, allowed); err != nil {
		return nil, err
	}
	if _, err := manifest.VerifyRoot(env, old); err != nil {
		switch {
		case errors.Is(err, manifest.ErrThreshold):
			return nil, fmt.Errorf("trust: the old root's keys did not sign enough (%w): give %d of its root keys with --key", err, old.Threshold)
		case errors.Is(err, manifest.ErrRootNotCoSigned):
			return nil, fmt.Errorf("trust: the new root keys did not sign enough (%w): give the private key of a replaced root key with --key as well", err)
		}
		return nil, err
	}
	return &Rotation{Envelope: env, Root: next, Diff: DiffRoots(old, next)}, nil
}

// sign adds one signature per distinct key of keys. A key whose id is not in allowed is refused and not skipped: it is
// a wrong file, and a tool that quietly ignored it would leave the operator thinking two keys had signed.
func sign(env *signv1.Envelope, keys []ed25519.PrivateKey, allowed map[string]bool) error {
	msg := manifest.SigningInput(env.PayloadType, env.Payload)
	done := map[string]bool{}
	for _, k := range keys {
		pub := PublicOf(k)
		id := manifest.KeyID(pub)
		if allowed != nil && !allowed[string(id)] {
			return fmt.Errorf("%w: %s", ErrEnvelopeKey, hex.EncodeToString(id))
		}
		if done[string(id)] {
			continue
		}
		done[string(id)] = true
		env.Signatures = append(env.Signatures, &signv1.Signature{KeyId: id, Sig: ed25519.Sign(k, msg)})
	}
	return nil
}

// GrantDiff is what changed in one grant: the key ids (hex) that come and go.
type GrantDiff struct {
	Role    string
	Added   []string
	Removed []string
}

// DiffRoots lists, per grant, the key ids that come and go between two roots: what the operator is
// asked to confirm at install (p6-ops 4.2 step 2). Only public identifiers.
func DiffRoots(old, next *signv1.Root) []GrantDiff {
	sets := func(r *signv1.Root) map[string]map[string]bool {
		out := map[string]map[string]bool{"root": {}, "bundle": {}, "policy": {}, "catalog": {}}
		for _, id := range r.GetRootKeyIds() {
			out["root"][hex.EncodeToString(id)] = true
		}
		for _, g := range r.GetRoles() {
			name := map[signv1.Role]string{signv1.Role_ROLE_BUNDLE: "bundle", signv1.Role_ROLE_POLICY: "policy", signv1.Role_ROLE_CATALOG: "catalog"}[g.Role]
			if name == "" {
				continue
			}
			for _, id := range g.KeyIds {
				out[name][hex.EncodeToString(id)] = true
			}
		}
		return out
	}
	a, b := sets(old), sets(next)
	var out []GrantDiff
	for _, role := range []string{"root", "bundle", "policy", "catalog"} {
		d := GrantDiff{Role: role}
		for id := range b[role] {
			if !a[role][id] {
				d.Added = append(d.Added, id)
			}
		}
		for id := range a[role] {
			if !b[role][id] {
				d.Removed = append(d.Removed, id)
			}
		}
		sort.Strings(d.Added)
		sort.Strings(d.Removed)
		out = append(out, d)
	}
	return out
}

// SignManifest adds the signatures of keys to an unsigned manifest envelope and checks the result
// against root with the very function a node runs, so a manifest this returns for is one the root
// accepts: the wrong key, too few keys, a kind that its payload type does not name and an expired grant
// all end here, with nothing written.
func SignManifest(env *signv1.Envelope, keys []ed25519.PrivateKey, root *signv1.Root, now time.Time) error {
	kind, ok := manifestKind(env.GetPayloadType())
	if !ok {
		return errors.New("trust: the envelope is not a bundle manifest")
	}
	if len(env.Signatures) != 0 {
		return errors.New("trust: the manifest is signed already; sign the unsigned file")
	}
	if err := sign(env, keys, nil); err != nil {
		return err
	}
	if _, err := manifest.VerifyManifest(env, root, kind, now.Unix()); err != nil {
		env.Signatures = nil
		return fmt.Errorf("trust: the signed manifest does not verify against the root: %w", err)
	}
	return nil
}

// manifestKind finds the Kind whose manifest payload type this is.
func manifestKind(payloadType string) (signv1.Kind, bool) {
	for n := range signv1.Kind_name {
		k := signv1.Kind(n)
		if k != signv1.Kind_KIND_UNSPECIFIED && manifest.ManifestPayloadType(k) == payloadType {
			return k, true
		}
	}
	return signv1.Kind_KIND_UNSPECIFIED, false
}

// WriteDiff prints the key ids that come and go in each grant, one line each. They are public identifiers.
func WriteDiff(w io.Writer, diff []GrantDiff) {
	for _, d := range diff {
		if len(d.Added)+len(d.Removed) == 0 {
			fmt.Fprintf(w, "  %-8s unchanged\n", d.Role)
			continue
		}
		for _, id := range d.Added {
			fmt.Fprintf(w, "  %-8s + %s\n", d.Role, id)
		}
		for _, id := range d.Removed {
			fmt.Fprintf(w, "  %-8s - %s\n", d.Role, id)
		}
	}
}
