package trust

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// VersionsFile is /etc/ctrlz/trust/versions.json: what the host tool installed (p6-ops 3.3, P7 10.4 step 4). It changes only by a
// command an operator types, because P7 9.2 copies the directory into a secrets object at every change.
const VersionsFile = "versions.json"

// Versions is versions.json.
type Versions struct {
	// Panel is the release version the host runs.
	Panel string `json:"panel"`
	// Node is the version of the node bundle of the release; it is never lowered, so a node installed with it is never offered an older one.
	Node uint64 `json:"node"`
	// MinVersion is the highest min_version of any panel release that was put in use on this host. It only rises: a rollback or a restore
	// that goes below it is refused, so two steps back cannot slip under the floor a newer release signed (p7-admin-ops 10.9, C3-SEC-R3-3).
	MinVersion uint64 `json:"min_version,omitempty"`
	// OSDebs is the version of the last os_debs set installed on this host.
	OSDebs uint64 `json:"os_debs"`
	// RebootRequired says an installed package asked for a reboot.
	RebootRequired bool `json:"reboot_required"`
}

// GrantHas reports whether the root's grant of role names the key: the check of p6-ops 9.3 step 1 that makes sure the root was
// made from this host's policy_key and catalog_key.
func GrantHas(r *signv1.Root, role signv1.Role, pub ed25519.PublicKey) bool {
	return grantHas(r, role, pub)
}

// ReadVersions reads versions.json; a missing file is the zero value.
func ReadVersions(dir string) (Versions, error) {
	b, err := readCapped(filepath.Join(dir, VersionsFile), 64<<10)
	if err != nil {
		if isNotExist(err) {
			return Versions{}, nil
		}
		return Versions{}, err
	}
	var v Versions
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		return Versions{}, errors.New("trust: versions.json does not decode")
	}
	return v, nil
}

// FirstInstall is step 2 of p6-ops 9.3 for the trust directory: roots/, catalog-keys.json (this host's catalog key as the panel's, the
// grant's other ids as offline), versions.json and, last, root.json, each by temp file and rename, so a stop leaves a directory the
// install can be run on again. An installed root of a higher or equal version stays (a rotation made later must not be undone by
// installing the release again), and versions.node is never lowered. restore leaves out catalog-keys.json: a restore brings it.
func FirstInstall(dir string, rootJSON []byte, catalogPub ed25519.PublicKey, v Versions, restore, allowLab bool) error {
	next, err := DecodeRoot(rootJSON)
	if err != nil {
		return fmt.Errorf("trust: the root file: %w", err)
	}
	if next.Version == 0 || len(next.Roles) == 0 {
		return errors.New("trust: the root file is not a root")
	}
	if err := CheckNotLab(next, allowLab); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(dir, RootsDir), 0o755); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		return err
	}
	keepRoot := false
	if cur, err := ReadRootFile(filepath.Join(dir, RootFile)); err == nil {
		if cur.Version > next.Version {
			keepRoot = true
			next = cur
		}
	} else if !isNotExist(err) {
		return fmt.Errorf("trust: the installed root.json: %w", err)
	}
	if !restore {
		keys, err := ReadCatalogKeys(dir)
		if err != nil {
			return err
		}
		keys = keys.WithPanelKey(KeyIDHex(catalogPub)).ForRoot(next)
		if err := WriteCatalogKeys(dir, keys); err != nil {
			return err
		}
	}
	if old, err := ReadVersions(dir); err == nil && old.Node > v.Node {
		v.Node = old.Node
	}
	// The highest min_version signed so far stays too: a repair install of the release in use must not reset the floor that a rollback or a
	// restore is judged against (C3-SEC-W22-4).
	if old, err := ReadVersions(dir); err == nil && old.MinVersion > v.MinVersion {
		v.MinVersion = old.MinVersion
	}
	if old, err := ReadVersions(dir); err == nil && old.OSDebs > v.OSDebs {
		v.OSDebs = old.OSDebs
	}
	vb, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := writeAtomic(dir, VersionsFile, append(vb, '\n'), 0o644); err != nil {
		return err
	}
	if keepRoot {
		return nil
	}
	return writeAtomic(dir, RootFile, rootJSON, 0o644)
}

// RootKeyID is the key id of a public key as the root's grants hold it.
func RootKeyID(pub ed25519.PublicKey) []byte { return manifest.KeyID(pub) }
