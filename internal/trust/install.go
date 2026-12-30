package trust

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"google.golang.org/protobuf/proto"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// InstallInput is what `ctrlz-host root install FILE` has (p6-ops 4.2 step 2).
type InstallInput struct {
	Dir  string // /etc/ctrlz/trust
	File []byte // the rotation envelope, as the operator's file holds it
	Now  time.Time
	// AllowLab lets a root with the lab test keys through: a lab build only.
	AllowLab bool
	// PolicyPub and CatalogPub are this host's policy_key and catalog_key. A root that lacks either would make every
	// node refuse every head, table or data bundle this panel signs, so it is refused here, before a node sees it.
	PolicyPub  ed25519.PublicKey
	CatalogPub ed25519.PublicKey
}

// InstallPlan is a rotation that passed every check and has not been written yet.
type InstallPlan struct {
	Old, Next *signv1.Root
	Diff      []GrantDiff
	// Installed says root.json is this very root already (a run that stopped after the rename): Commit writes only what is
	// missing, so the command can be run again.
	Installed bool
	// DroppedOffline is the offline catalog keys that the installed root grants and this one does not: a data bundle they
	// signed, such as those of a release, is refused once it is installed. It is warned about and not refused, since
	// retiring such a key is a rotation too.
	DroppedOffline []string

	// keepEnvelope says roots/<n>.json holds this very file already, so Commit does not write it again.
	keepEnvelope bool

	dir      string
	file     []byte
	catalog  CatalogKeys
	rootJSON []byte
}

// PlanInstall judges a rotation against the installed root and the host's keys, writes nothing and returns the plan. The
// judgement of the signatures is manifest.VerifyRoot, run from the installed root: the one function a node runs.
func PlanInstall(in InstallInput) (*InstallPlan, error) {
	if len(in.PolicyPub) != ed25519.PublicKeySize || len(in.CatalogPub) != ed25519.PublicKeySize {
		return nil, errors.New("trust: this host's policy_key and catalog_key are needed to judge a root")
	}
	old, err := ReadRootFile(filepath.Join(in.Dir, RootFile))
	if err != nil {
		return nil, fmt.Errorf("trust: the installed root.json: %w", err)
	}
	rot, err := DecodeEnvelope(in.File)
	if err != nil {
		return nil, err
	}
	peek, err := rootOf(rot)
	if err != nil {
		return nil, err
	}
	if _, err := chainItem(rot); err != nil {
		return nil, err
	}
	p := &InstallPlan{Old: old, dir: in.Dir, file: in.File}
	if peek.Version == old.Version && proto.Equal(peek, old) {
		// Same content as what is installed. The signatures on this file are still not taken on trust: Commit would write it
		// as roots/<n>.json and the hub sends that file to every node, which refuses an envelope it cannot verify and stays
		// on its old root for good. So the file is either the one roots/<n>.json holds already (nothing is written), or it
		// is proven against the root before this one, the way a node would prove it.
		p.Next, p.Installed = old, true
		if err := p.proveRepair(rot, old); err != nil {
			return nil, err
		}
	} else {
		next, err := manifest.VerifyRoot(rot, old)
		if err != nil {
			if errors.Is(err, manifest.ErrRootVersion) {
				return nil, fmt.Errorf("trust: the installed root is version %d and this file carries version %d; install each rotation in order: %w", old.Version, peek.Version, err)
			}
			return nil, err
		}
		p.Next = next
	}
	if err := CheckNotLab(p.Next, in.AllowLab); err != nil {
		return nil, err
	}
	now := in.Now.Unix()
	if p.Next.ExpiresAt <= now {
		return nil, errors.New("trust: the new root is expired already")
	}
	for _, g := range p.Next.Roles {
		if g.ExpiresAt <= now {
			return nil, fmt.Errorf("trust: a grant of the new root is expired already (role %s)", g.Role)
		}
	}
	if !grantHas(p.Next, signv1.Role_ROLE_POLICY, in.PolicyPub) {
		return nil, errors.New("trust: the new root's policy grant lacks the public half of this host's policy_key; nodes would refuse every head and table")
	}
	if !grantHas(p.Next, signv1.Role_ROLE_CATALOG, in.CatalogPub) {
		return nil, errors.New("trust: the new root's catalog grant lacks the public half of this host's catalog_key; nodes would refuse every data bundle")
	}
	prev, err := ReadCatalogKeys(in.Dir)
	if err != nil {
		return nil, err
	}
	host := prev.WithPanelKey(KeyIDHex(in.CatalogPub))
	p.catalog = host.ForRoot(p.Next)
	for _, id := range host.ForRoot(old).Offline {
		if !slices.Contains(p.catalog.Offline, id) {
			p.DroppedOffline = append(p.DroppedOffline, id)
		}
	}
	if p.rootJSON, err = EncodeRoot(p.Next); err != nil {
		return nil, err
	}
	p.Diff = DiffRoots(old, p.Next)
	return p, nil
}

// proveRepair judges a file whose root is the installed one. A file byte-equal to roots/<n>.json is what the chain sends
// already; any other must verify against roots/<n-1>.json, and with no such file nothing can be proven, so it is refused
// and roots/<n>.json is left as it is.
func (p *InstallPlan) proveRepair(rot *signv1.Envelope, installed *signv1.Root) error {
	roots := filepath.Join(p.dir, RootsDir)
	name := strconv.FormatUint(installed.Version, 10) + ".json"
	if have, err := readCapped(filepath.Join(roots, name), maxEnvelopeFile); err == nil && bytes.Equal(have, p.file) {
		p.keepEnvelope = true
		return nil
	}
	prevName := strconv.FormatUint(installed.Version-1, 10) + ".json"
	prevEnv, err := ReadEnvelopeFile(filepath.Join(roots, prevName))
	if err != nil {
		return fmt.Errorf("trust: this file carries the installed root and its signatures cannot be proven here (roots/%s cannot be read); it is not written: %w", prevName, err)
	}
	prev, err := rootOf(prevEnv)
	if err != nil {
		return fmt.Errorf("trust: roots/%s: %w", prevName, err)
	}
	next, err := manifest.VerifyRoot(rot, prev)
	if err != nil {
		return fmt.Errorf("trust: the signatures of this file do not verify against the previous root, so it is not written: %w", err)
	}
	if !proto.Equal(next, installed) {
		return errors.New("trust: this file does not carry the installed root")
	}
	return nil
}

func grantHas(r *signv1.Root, role signv1.Role, pub ed25519.PublicKey) bool {
	id := manifest.KeyID(pub)
	for _, g := range r.Roles {
		if g.Role != role {
			continue
		}
		for _, k := range g.KeyIds {
			if bytes.Equal(k, id) {
				return true
			}
		}
	}
	return false
}

// Commit writes roots/<n>.json, catalog-keys.json and then root.json by rename, in that order (p6-ops 4.2 step 2): the
// file that decides what the three services read comes last, so a stop anywhere before it leaves the old root and a
// plan that can be made again.
func (p *InstallPlan) Commit() error {
	if err := os.MkdirAll(filepath.Join(p.dir, RootsDir), 0o755); err != nil {
		return err
	}
	if !p.keepEnvelope {
		if err := writeAtomic(filepath.Join(p.dir, RootsDir), strconv.FormatUint(p.Next.Version, 10)+".json", p.file, 0o644); err != nil {
			return err
		}
	}
	if err := WriteCatalogKeys(p.dir, p.catalog); err != nil {
		return err
	}
	if p.Installed {
		return nil
	}
	return writeAtomic(p.dir, RootFile, p.rootJSON, 0o644)
}
