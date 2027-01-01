package trust

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// The offline machine carries its own trust forward. The panel server holds a root.json too, and whoever takes that server
// can edit it: keep two real root keys, swap the third key or the policy key for his own, and wait for the owner to carry
// the file to the offline machine and rotate it with two real keys. The result would verify against the genuine root on
// every node, signed by the owner, and the diff would say "unchanged" because it is taken against the forged file. So the
// only plain Root the offline tool starts from is the version 1 file `init` wrote on that machine, and every later version
// comes as the signed rotation envelopes on top of it, each judged the way a node judges it.

// ErrBaseRoot is returned for a plain root that is not the one `init` writes.
var ErrBaseRoot = errors.New("trust: not the root.json that `init` wrote")

// CurrentRoot is the root the offline tool works from: base, which must have the shape of a first root, followed through
// each rotation envelope of chain in order.
func CurrentRoot(base *signv1.Root, chain []*signv1.Envelope) (*signv1.Root, error) {
	if err := checkBase(base); err != nil {
		return nil, err
	}
	cur := base
	for i, env := range chain {
		next, err := manifest.VerifyRoot(env, cur)
		if err != nil {
			if errors.Is(err, manifest.ErrRootVersion) {
				return nil, fmt.Errorf("trust: rotation %d of the chain is not version %d: give every root-N.json since root.json, oldest first: %w", i+1, cur.Version+1, err)
			}
			return nil, fmt.Errorf("trust: rotation %d of the chain does not verify against version %d: %w", i+1, cur.Version, err)
		}
		cur = next
	}
	return cur, nil
}

// checkBase holds a plain root to what NewRoot makes. It cannot prove where the file came from, which is why the pages say
// to keep root.json with the keys; it does refuse a later version (the file a panel server holds after a rotation) and a
// root whose thresholds were lowered.
func checkBase(r *signv1.Root) error {
	switch {
	case r == nil:
		return ErrBaseRoot
	case r.Version != 1:
		return fmt.Errorf("%w: it is version %d; give the version 1 file as --root and each later root-N.json with --chain", ErrBaseRoot, r.Version)
	case r.Threshold != RootThreshold || len(r.RootKeyIds) != 3:
		return fmt.Errorf("%w: it has %d root keys and a threshold of %d, and `init` makes 3 with a threshold of %d", ErrBaseRoot, len(r.RootKeyIds), r.Threshold, RootThreshold)
	}
	for _, g := range r.Roles {
		if g.Role == signv1.Role_ROLE_BUNDLE && g.Threshold >= RootThreshold {
			return nil
		}
	}
	return fmt.Errorf("%w: code is not signed by two root keys in it", ErrBaseRoot)
}

// GrantIDs is the hex key ids of one role of a root, for the tool to print them in full.
func GrantIDs(r *signv1.Root, role signv1.Role) []string {
	var out []string
	for _, g := range r.GetRoles() {
		if g.Role == role {
			for _, id := range g.KeyIds {
				out = append(out, fmt.Sprintf("%x", id))
			}
		}
	}
	return out
}

// DroppedSigners is the root keys that sign code in old and no longer do in next. Code needs two signatures of the root in
// use, so a node, Xray or panel file signed before keeps only those of the keys that stay: with root key 1 or 2 replaced, no
// release signed as the pages say (with those two) verifies any more, and both tools say so before the root is installed.
func DroppedSigners(old, next *signv1.Root) []string {
	kept := GrantIDs(next, signv1.Role_ROLE_BUNDLE)
	var out []string
	for _, id := range GrantIDs(old, signv1.Role_ROLE_BUNDLE) {
		if !slices.Contains(kept, id) {
			out = append(out, id)
		}
	}
	return out
}

// DroppedSignerWarning is what the offline tool and `root install` print for one of them.
func DroppedSignerWarning(id string) string {
	return "WARNING: this root drops root key " + id + " from code signing. A node, xray or panel file needs two root keys of the root in use, so one signed with this key before may not verify any more. If your releases were signed with it: build, sign and install a new release right after this root is installed, enrol or replace no node before that, and expect no way back from that first upgrade."
}

// KindName is the name of the bundle kind a manifest payload type is for, as `ctrlz-release build --kind` and
// `sign-manifest --kind` write it.
func KindName(payloadType string) (string, bool) {
	k, ok := manifestKind(payloadType)
	if !ok {
		return "", false
	}
	return strings.ToLower(strings.TrimPrefix(k.String(), "KIND_")), true
}
