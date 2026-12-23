package trust

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strconv"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// The judgements of the policy key rotation (p7-admin-ops 10.6). The command that runs it is `ctrlz rotate policy` in
// internal/hostcli; what is decided here is pure (a directory and a list), so each case is a unit test with no container.
//
// The order a rotation must keep is: the new key is named by a root that every node holds, and only then does the hub sign
// with it. A node verifies a head against the policy grant of the root it holds, so a head signed by a key its root does not
// name is refused, and a node that refuses heads is cut off from every change of its rules until it is enrolled again.

// ErrPolicyNotNamed is a key that the installed root's policy grant does not hold.
var ErrPolicyNotNamed = errors.New("trust: the installed root's policy grant does not name this key")

// maxSafeRootVersion is the last whole number a JSON reader may hold exactly (2^53 - 1): a root_version above it is a node
// making a number up, not a root.
const maxSafeRootVersion = 1<<53 - 1

// PolicyNamedSince is the lowest root version V such that the installed root and every root back to V name pub in their policy
// grant: the version a node must hold before it can verify a head signed with pub. It is read from root.json and from
// roots/<n>.json, and it stops at the first root that does not name the key, is not there, or cannot be read. Stopping early
// makes V higher, never lower, so a damaged or missing file asks more of the nodes and cannot make a cutover earlier than it
// should be (the version 1 root has no file in roots/, so a key that the first root names is "since 2" here, which is also
// safe). ErrPolicyNotNamed when the installed root itself does not name pub.
func PolicyNamedSince(dir string, pub ed25519.PublicKey) (uint64, error) {
	cur, err := ReadRootFile(filepath.Join(dir, RootFile))
	if err != nil {
		return 0, err
	}
	if !grantHas(cur, signv1.Role_ROLE_POLICY, pub) {
		return 0, ErrPolicyNotNamed
	}
	since := cur.Version
	for v := cur.Version - 1; v >= 2 && v < cur.Version; v-- {
		env, err := ReadEnvelopeFile(filepath.Join(dir, RootsDir, strconv.FormatUint(v, 10)+".json"))
		if err != nil {
			break
		}
		r, err := rootOf(env)
		if err != nil || r.Version != v || !grantHas(r, signv1.Role_ROLE_POLICY, pub) {
			break
		}
		since = v
	}
	return since, nil
}

// PolicyKeysOtherThan lists the id (hex) of every key the installed root's policy grant names besides live. A rotation is over
// only when this is empty: until the root that drops the old key is installed, every node still accepts heads signed by it.
func PolicyKeysOtherThan(dir string, live ed25519.PublicKey) ([]string, error) {
	cur, err := ReadRootFile(filepath.Join(dir, RootFile))
	if err != nil {
		return nil, err
	}
	liveID := manifest.KeyID(live)
	var out []string
	for _, g := range cur.Roles {
		if g.Role != signv1.Role_ROLE_POLICY {
			continue
		}
		for _, k := range g.KeyIds {
			if !bytes.Equal(k, liveID) {
				out = append(out, hex.EncodeToString(k))
			}
		}
	}
	return out, nil
}

// NodeRoot is one node and the root version it last reported, the row `ctrlz-admin trust --json` prints and the host tool reads
// (a contract between the two, as hostops.BundleRow is for `bundles`). RootVersion is nil when the node has reported none: a node
// that has never sent a heartbeat, or one whose report is not a number a root version can be.
type NodeRoot struct {
	NodeID      string  `json:"node_id"`
	Name        string  `json:"name"`
	Status      string  `json:"status"`
	RootVersion *uint64 `json:"root_version"`
}

// ReportedRootVersion reads root_version out of a node's version_info. What a node says is the node's: a value that is not a whole
// number from 1 to 2^53-1 is no report, so a node cannot turn the rotation check on by a number it made up. (The admin API
// reads the same field for the Trust page with the same bound.)
func ReportedRootVersion(versionInfo []byte) *uint64 {
	var in struct {
		RootVersion *int64 `json:"root_version"`
	}
	if len(versionInfo) == 0 || json.Unmarshal(versionInfo, &in) != nil || in.RootVersion == nil {
		return nil
	}
	if *in.RootVersion < 1 || *in.RootVersion > maxSafeRootVersion {
		return nil
	}
	v := uint64(*in.RootVersion)
	return &v
}

// NodesBehind are the nodes that cannot yet verify a head signed by a key that the root of version need first names: every node
// that is not revoked and has not reported need or more (10.6: "every non-revoked node"). A node with no report counts as behind,
// because the one thing the hub cannot learn from it is that it holds the root. A revoked node is no longer sent a head, so it
// holds the rotation up for nobody. Any status but "revoked" counts, so a status that is new to this code holds the cutover and
// does not let it through.
func NodesBehind(nodes []NodeRoot, need uint64) []NodeRoot {
	var out []NodeRoot
	for _, n := range nodes {
		if n.Status == "revoked" {
			continue
		}
		if n.RootVersion == nil || *n.RootVersion < need {
			out = append(out, n)
		}
	}
	return out
}
