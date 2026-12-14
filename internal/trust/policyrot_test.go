package trust

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// chainDir writes a trust directory whose policy grant, version by version from 2, is the given list of keys (version 1 names
// first). The last version is root.json and also roots/<n>.json, as `root install` leaves it.
func chainDir(t *testing.T, ks keyset, first ed25519.PrivateKey, grants ...[]ed25519.PrivateKey) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, RootsDir), 0o755); err != nil {
		t.Fatal(err)
	}
	root, err := NewRoot(InitInput{Now: testNow, RootPubs: pubs(ks.root...), PolicyPubs: pubs(first), CatalogPubs: pubs(ks.catalog)})
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range grants {
		rot, err := Rotate(RotateInput{Old: root, Signers: []ed25519.PrivateKey{ks.root[0], ks.root[1]}, PolicyPubs: pubs(g...), Now: testNow})
		if err != nil {
			t.Fatal(err)
		}
		enc, err := EncodeEnvelope(rot.Envelope)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, RootsDir, strconv.FormatUint(rot.Root.Version, 10)+".json"), enc, 0o644); err != nil {
			t.Fatal(err)
		}
		root = rot.Root
	}
	rj, err := EncodeRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, RootFile), rj, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestPolicyNamedSinceIsTheFirstRootOfTheUnbrokenRunThatNamesTheKey(t *testing.T) {
	ks := newKeyset(t)
	a, b := ks.policy, newKey(t)
	both, onlyA, onlyB := []ed25519.PrivateKey{a, b}, []ed25519.PrivateKey{a}, []ed25519.PrivateKey{b}
	cases := []struct {
		name   string
		dir    func() string
		key    ed25519.PrivateKey
		want   uint64
		wantEr error
	}{
		{"named by the first rotation and kept", func() string { return chainDir(t, ks, a, both, both, both) }, b, 2, nil},
		// The key left and came back: the nodes that held the root of the gap cannot verify it, so the run starts again at 4.
		{"named, dropped, named again", func() string { return chainDir(t, ks, a, both, onlyA, both) }, b, 4, nil},
		{"the old key is named by version 1, which has no file, so since 2", func() string { return chainDir(t, ks, a, both, both) }, a, 2, nil},
		{"the installed root does not name it", func() string { return chainDir(t, ks, a, onlyA, onlyA) }, b, 0, ErrPolicyNotNamed},
		{"the following root dropped the old key", func() string { return chainDir(t, ks, a, both, onlyB) }, a, 0, ErrPolicyNotNamed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := PolicyNamedSince(c.dir(), PublicOf(c.key))
			if !errors.Is(err, c.wantEr) || got != c.want {
				t.Fatalf("got %d, %v; want %d, %v", got, err, c.want, c.wantEr)
			}
		})
	}
}

// A file that is not there or does not read only raises the version asked of the nodes; it never lowers it.
func TestPolicyNamedSinceNeverGoesBelowAGapOrADamagedFile(t *testing.T) {
	ks := newKeyset(t)
	a, b := ks.policy, newKey(t)
	both := []ed25519.PrivateKey{a, b}
	for _, damage := range []func(dir string){
		func(dir string) { _ = os.Remove(filepath.Join(dir, RootsDir, "3.json")) },
		func(dir string) { _ = os.WriteFile(filepath.Join(dir, RootsDir, "3.json"), []byte("{"), 0o644) },
		// A file that carries another version than its name is not trusted for the name.
		func(dir string) {
			raw, _ := os.ReadFile(filepath.Join(dir, RootsDir, "2.json"))
			_ = os.WriteFile(filepath.Join(dir, RootsDir, "3.json"), raw, 0o644)
		},
	} {
		dir := chainDir(t, ks, a, both, both, both, both) // version 5
		damage(dir)
		got, err := PolicyNamedSince(dir, PublicOf(b))
		if err != nil || got != 4 {
			t.Errorf("damaged chain: since %d, %v; want 4 (the run that can be read)", got, err)
		}
	}
}

func TestNodesBehind(t *testing.T) {
	v := func(n uint64) *uint64 { return &n }
	nodes := []NodeRoot{
		{NodeID: "1", Status: "active", RootVersion: v(5)},
		{NodeID: "2", Status: "active", RootVersion: v(4)},
		{NodeID: "3", Status: "draining", RootVersion: v(9)},
		{NodeID: "4", Status: "pending"},
		{NodeID: "5", Status: "revoked", RootVersion: v(1)},
		{NodeID: "6", Status: "revoked"},
		{NodeID: "7", Status: "somethingnew", RootVersion: v(2)},
	}
	var got []string
	for _, n := range NodesBehind(nodes, 5) {
		got = append(got, n.NodeID)
	}
	want := []string{"2", "4", "7"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("behind %v, want %v: revoked nodes never hold it up, an unreported or unknown one always does", got, want)
	}
	if len(NodesBehind(nil, 5)) != 0 {
		t.Errorf("no node, nobody behind")
	}
}

func TestReportedRootVersionHoldsANodeToTheRangeOfARootVersion(t *testing.T) {
	cases := []struct {
		in   string
		want uint64 // 0: no report
	}{
		{`{"root_version": 7}`, 7},
		{`{"root_version": 9007199254740991}`, 9007199254740991},
		{`{"root_version": 9007199254740992}`, 0},
		{`{"root_version": 0}`, 0},
		{`{"root_version": -3}`, 0},
		{`{"root_version": "7"}`, 0},
		{`{"root_version": 7.5}`, 0},
		{`{"root_version": null}`, 0},
		{`{"bundles": []}`, 0},
		{``, 0},
		{`not json`, 0},
	}
	for _, c := range cases {
		got := ReportedRootVersion([]byte(c.in))
		switch {
		case c.want == 0 && got != nil:
			t.Errorf("%q: got %d, want no report", c.in, *got)
		case c.want != 0 && (got == nil || *got != c.want):
			t.Errorf("%q: got %v, want %d", c.in, got, c.want)
		}
	}
}

// A rotation is over only when the installed root names the live key alone.
func TestPolicyKeysOtherThanListsTheRetiredKeysTheInstalledRootStillNames(t *testing.T) {
	ks := newKeyset(t)
	a, b := ks.policy, newKey(t)
	dir := chainDir(t, ks, a, []ed25519.PrivateKey{a, b})
	got, err := PolicyKeysOtherThan(dir, PublicOf(b))
	if err != nil || len(got) != 1 || got[0] != KeyIDHex(PublicOf(a)) {
		t.Fatalf("both named, b live: %v, %v", got, err)
	}
	dir = chainDir(t, ks, a, []ed25519.PrivateKey{a, b}, []ed25519.PrivateKey{b})
	if got, err = PolicyKeysOtherThan(dir, PublicOf(b)); err != nil || len(got) != 0 {
		t.Fatalf("b alone: %v, %v", got, err)
	}
	if _, err = PolicyKeysOtherThan(t.TempDir(), PublicOf(b)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no root.json: %v", err)
	}
}
