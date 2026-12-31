package rootcmd

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// manifestFile writes the unsigned envelope of a manifest of kind.
func (w *workspace) manifestFile(name string, kind signv1.Kind) string {
	w.t.Helper()
	payload, err := proto.Marshal(&signv1.Manifest{Kind: kind, Version: 7, Tag: "v1", CreatedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix()})
	if err != nil {
		w.t.Fatal(err)
	}
	b, err := trust.EncodeEnvelope(&signv1.Envelope{PayloadType: manifest.ManifestPayloadType(kind), Payload: payload})
	if err != nil {
		w.t.Fatal(err)
	}
	p := w.p(name)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		w.t.Fatal(err)
	}
	return p
}

// Two rotations in a row with nothing but the files the offline machine made itself: the procedure of the key pages, which
// a new policy or catalog key needs twice. Mutations caught: a chain that is read and not followed, so the second rotation
// makes version 2 again; no plain root for the build machine, or one that is not the new root.
func TestTwoRotationsWithTheOfflineMachinesOwnFiles(t *testing.T) {
	w := newWorkspace(t)
	v1, err := trust.ReadRootFile(w.rootFile())
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"next", "offline"} {
		if r := run(t, Env{}, "keygen", "--out", w.p(n)); r.code != 0 {
			t.Fatal(r)
		}
	}
	keys := []string{"--key", w.key(1), "--key", w.key(2)}
	two := append([]string{"rotate", "--root", w.rootFile(), "--out", w.p("root-2.json"),
		"--policy-pub", w.p("policy_key.pub"), "--policy-pub", w.p("next.pub")}, keys...)
	if r := run(t, Env{}, two...); r.code != 0 {
		t.Fatalf("first rotation: %+v", r)
	}
	three := append([]string{"rotate", "--root", w.rootFile(), "--chain", w.p("root-2.json"), "--out", w.p("root-3.json"),
		"--policy-pub", w.p("next.pub")}, keys...)
	r := run(t, Env{}, three...)
	if r.code != 0 {
		t.Fatalf("second rotation: %+v", r)
	}
	if !strings.Contains(r.stdout, "the root being changed: version 2, 2 of 3 root keys sign") {
		t.Errorf("the root being changed is not printed: %q", r.stdout)
	}
	for _, id := range v1.RootKeyIds {
		if !strings.Contains(r.stdout, hex.EncodeToString(id)) {
			t.Errorf("root key %x is not printed in full", id)
		}
	}
	// A node follows the same two envelopes, and the plain file is the root it ends on.
	cur := v1
	for _, n := range []string{"root-2.json", "root-3.json"} {
		env, err := trust.ReadEnvelopeFile(w.p(n))
		if err != nil {
			t.Fatal(err)
		}
		if cur, err = manifest.VerifyRoot(env, cur); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
	}
	plain, err := trust.ReadRootFile(w.p("root-3.root.json"))
	if err != nil || !proto.Equal(plain, cur) {
		t.Errorf("root-3.root.json is not the root of the chain: %v", err)
	}
	// A manifest is signed against the chain too.
	in := w.manifestFile("node.json", signv1.Kind_KIND_NODE)
	s := run(t, Env{}, "sign-manifest", "--root", w.rootFile(), "--chain", w.p("root-2.json"), "--chain", w.p("root-3.json"),
		"--kind", "node", "--key", w.key(1), "--key", w.key(2), "--out", w.p("node.signed.json"), in)
	if s.code != 0 {
		t.Fatalf("sign-manifest with the chain: %+v", s)
	}
	// The chain out of order or with a gap is refused.
	if r := run(t, Env{}, "rotate", "--root", w.rootFile(), "--chain", w.p("root-3.json"), "--key", w.key(1), "--key", w.key(2), "--out", w.p("x.json")); r.code != 1 || !strings.Contains(r.err, "oldest first") {
		t.Errorf("a chain with a gap: %+v", r)
	}
}

// The root.json of a panel server is never the base: its holder can edit it. Mutations caught: rotate or sign-manifest
// taking a plain root of a later version, or one whose threshold was lowered around a swapped key (two real root keys kept,
// so that the owner's own signatures would carry the thief's file to every node).
func TestAPlainRootThatInitDidNotWriteIsRefused(t *testing.T) {
	w := newWorkspace(t)
	if r := run(t, Env{}, "rotate", "--root", w.rootFile(), "--key", w.key(1), "--key", w.key(2), "--out", w.p("root-2.json")); r.code != 0 {
		t.Fatal(r)
	}
	v1, err := trust.ReadRootFile(w.rootFile())
	if err != nil {
		t.Fatal(err)
	}
	if r := run(t, Env{}, "keygen", "--out", w.p("thief")); r.code != 0 {
		t.Fatal(r)
	}
	thiefPEM, err := os.ReadFile(w.p("thief.pub"))
	if err != nil {
		t.Fatal(err)
	}
	thief, err := trust.ParsePublic(thiefPEM)
	if err != nil {
		t.Fatal(err)
	}
	forged := proto.Clone(v1).(*signv1.Root)
	forged.Threshold = 1
	forged.Keys = append(forged.Keys, &signv1.PublicKey{KeyId: manifest.KeyID(thief), Ed25519: thief})
	forged.RootKeyIds[2] = manifest.KeyID(thief)
	for _, g := range forged.Roles {
		if g.Role == signv1.Role_ROLE_BUNDLE {
			g.Threshold, g.KeyIds = 1, forged.RootKeyIds
		}
	}
	b, err := trust.EncodeRoot(forged)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(w.p("forged.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	served, err := os.ReadFile(w.p("root-2.root.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(w.p("served.json"), served, 0o644); err != nil {
		t.Fatal(err)
	}
	for name, base := range map[string]string{"a lowered threshold": w.p("forged.json"), "a later version": w.p("served.json")} {
		out := w.p("bad.json")
		r := run(t, Env{}, "rotate", "--root", base, "--key", w.key(1), "--key", w.key(2), "--out", out)
		if r.code != 1 || !strings.Contains(r.err, "init") {
			t.Errorf("%s: rotate: %+v", name, r)
		}
		if _, err := os.Stat(out); err == nil {
			t.Errorf("%s: a rotation was written", name)
		}
		in := w.manifestFile("m.json", signv1.Kind_KIND_NODE)
		if r := run(t, Env{}, "sign-manifest", "--root", base, "--kind", "node", "--key", w.key(1), "--key", w.key(2), "--out", w.p("s.json"), in); r.code != 1 {
			t.Errorf("%s: sign-manifest: %+v", name, r)
		}
	}
}

// The signer names the kind, sees what the file says and the hash of its bytes, and no reserved kind is signed. Mutations
// caught: the kind taken from the file alone (a certs file under the name of a filters file would be signed by the same
// key); the hash of something other than the file read; certs or images allowed outside a lab build.
func TestSignManifestSignsOnlyTheKindNamed(t *testing.T) {
	w := newWorkspace(t)
	if r := run(t, Env{}, "keygen", "--out", w.p("offline")); r.code != 0 {
		t.Fatal(r)
	}
	sign := func(env Env, kind, in, out string) result {
		return run(t, env, "sign-manifest", "--root", w.rootFile(), "--kind", kind, "--key", w.p("catalog_key"), "--out", w.p(out), in)
	}
	certs := w.manifestFile("filters.manifest.unsigned.json", signv1.Kind_KIND_CERTS)
	if r := sign(Env{}, "filters", certs, "a.json"); r.code != 1 || !strings.Contains(r.err, "certs manifest") {
		t.Errorf("a certs manifest signed as filters: %+v", r)
	}
	if r := sign(Env{}, "certs", certs, "b.json"); r.code != 1 || !strings.Contains(r.err, "reserved") {
		t.Errorf("a reserved kind: %+v", r)
	}
	for _, n := range []string{"a.json", "b.json"} {
		if _, err := os.Stat(w.p(n)); err == nil {
			t.Errorf("%s was written", n)
		}
	}
	filters := w.manifestFile("filters.json", signv1.Kind_KIND_FILTERS)
	r := sign(Env{}, "filters", filters, "c.json")
	if r.code != 0 {
		t.Fatalf("%+v", r)
	}
	b, err := os.ReadFile(filters)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	if !strings.Contains(r.stdout, "sha256 of filters.json: "+hex.EncodeToString(sum[:])) || !strings.Contains(r.stdout, `to sign: filters, tag "v1", version 7,`) {
		t.Errorf("what is signed is not shown: %q", r.stdout)
	}
	if r := run(t, Env{}, "sign-manifest", "--root", w.rootFile(), "--key", w.p("catalog_key"), "--out", w.p("d.json"), filters); r.code != 2 {
		t.Errorf("without --kind: %+v", r)
	}
}

// A rotation that drops a catalog key says so. Mutation caught: the warning gone, so a `--catalog-pub NEW` that also drops
// catalog_offline reads like any other change.
func TestRotateWarnsWhenACatalogKeyIsDropped(t *testing.T) {
	w := newWorkspace(t)
	if r := run(t, Env{}, "keygen", "--out", w.p("next")); r.code != 0 {
		t.Fatal(r)
	}
	r := run(t, Env{}, "rotate", "--root", w.rootFile(), "--key", w.key(1), "--key", w.key(2), "--catalog-pub", w.p("next.pub"), "--out", w.p("root-2.json"))
	if r.code != 0 || !strings.Contains(r.stdout, "WARNING: the catalog role drops key ") {
		t.Errorf("dropping the catalog key: %+v", r)
	}
	keep := run(t, Env{}, "rotate", "--root", w.rootFile(), "--key", w.key(1), "--key", w.key(2), "--out", w.p("keep.json"))
	if keep.code != 0 || strings.Contains(keep.stdout, "WARNING") {
		t.Errorf("a rotation that keeps every key warns: %+v", keep)
	}
}

// A panel server is refused at the moment the root is made: after `ctrlz-host keys`, before Docker is there, and the
// refusal names what it found. Mutations caught: the marks of a release-installed server dropped from the list; a refusal
// that does not say which path caused it; a mark that cannot be looked at taken as absent.
func TestAServerThatOnlyRanKeysIsRefused(t *testing.T) {
	dir := t.TempDir()
	for _, mark := range []string{"/srv/ctrlz", "/etc/ctrlz/trust", "/opt/ctrlz"} {
		r := run(t, Env{Stat: only(mark)}, "keygen", "--out", filepath.Join(dir, "k"))
		if r.code != 1 || !strings.Contains(r.err, "panel server: "+mark+" is here") {
			t.Errorf("with %s: %+v", mark, r)
		}
	}
	if err := lookFor(statPath, []mark{{path: filepath.Join(dir, "nothing")}}); err != nil {
		t.Errorf("a missing path is taken as there: %v", err)
	}
	// A path the system cannot look at (here a name it refuses) counts as there, and the refusal says it was not read.
	if err := lookFor(statPath, []mark{{path: filepath.Join(dir, "a\x00b"), closedIsAbsent: true}}); err == nil || !strings.Contains(err.Error(), "cannot be looked at") {
		t.Errorf("a path that cannot be looked at: %v", err)
	}
}

// The Linux client script keeps its configuration in /etc/ctrlz, which only root may look into, and an owner's offline
// laptop may have run it: for an ordinary user that machine is no panel server. Every other mark in a closed folder still
// refuses. Mutations caught: the exception gone, or given to every mark; a permission error no longer told apart by the
// real file system's answer.
func TestAClosedFolderHidesOnlyTheClientsOwnMark(t *testing.T) {
	var closed []string
	for _, m := range onlineMarks() {
		if m.closedIsAbsent {
			closed = append(closed, m.path)
		}
	}
	if strings.Join(closed, " ") != "/etc/ctrlz/trust" {
		t.Fatalf("the marks that pass in a closed folder are %v", closed)
	}
	if runtime.GOOS != "linux" || os.Geteuid() == 0 {
		t.Skip("needs a Linux user that a mode can stop")
	}
	parent := filepath.Join(t.TempDir(), "ctrlz")
	if err := os.MkdirAll(filepath.Join(parent, "trust"), 0o700); err != nil {
		t.Fatal(err)
	}
	// No permission at all stands for the 0700 of another owner, which a test cannot make without being root.
	if err := os.Chmod(parent, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(parent, 0o700) })
	p := filepath.Join(parent, "trust")
	if err := lookFor(statPath, []mark{{path: p, closedIsAbsent: true}}); err != nil {
		t.Errorf("the client's folder is taken as a panel server: %v", err)
	}
	if err := lookFor(statPath, []mark{{path: p}}); err == nil || !strings.Contains(err.Error(), p+" cannot be looked at") {
		t.Errorf("another mark in a closed folder: %v", err)
	}
}

// The shape of a version 1 root proves nothing about who made it: a thief can put his key in place of the third one and
// keep the two the owner signs with. What tells the two files apart is the hash `init` printed, so both commands print the
// hash of the file they start from and `--root-hash` refuses another. Mutations caught: the hash no longer printed, or of
// other bytes; --root-hash not compared, or compared only after something was written.
func TestTheRootIsToldApartByItsHash(t *testing.T) {
	w := newWorkspace(t)
	b, err := os.ReadFile(w.rootFile())
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	hash := hex.EncodeToString(sum[:])
	r := run(t, Env{}, "rotate", "--root", w.rootFile(), "--root-hash", strings.ToUpper(hash), "--key", w.key(1), "--key", w.key(2), "--out", w.p("root-2.json"))
	if r.code != 0 || !strings.Contains(r.stdout, "sha256 of root.json: "+hash+"\n") {
		t.Fatalf("rotate with the hash of init: %+v", r)
	}
	filters := w.manifestFile("filters.manifest.unsigned.json", signv1.Kind_KIND_FILTERS)
	wrong := strings.Repeat("0", len(hash))
	for name, args := range map[string][]string{
		"rotate":        {"rotate", "--root", w.rootFile(), "--root-hash", wrong, "--key", w.key(1), "--key", w.key(2), "--out", w.p("x.json")},
		"sign-manifest": {"sign-manifest", "--root", w.rootFile(), "--root-hash", wrong, "--kind", "filters", "--key", w.p("catalog_key"), "--out", w.p("x.json"), filters},
	} {
		r := run(t, Env{}, args...)
		if r.code != 1 || !strings.Contains(r.err, "--root-hash") || !strings.Contains(r.stdout, "sha256 of root.json: "+hash) {
			t.Errorf("%s with another hash: %+v", name, r)
		}
		if _, err := os.Stat(w.p("x.json")); err == nil {
			t.Fatalf("%s wrote a file from a root it refused", name)
		}
	}
	r = run(t, Env{}, "sign-manifest", "--root", w.rootFile(), "--root-hash", hash, "--kind", "filters", "--key", w.p("catalog_key"), "--out", w.p("ok.json"), filters)
	if r.code != 0 || !strings.Contains(r.stdout, "sha256 of root.json: "+hash) {
		t.Errorf("sign-manifest with the hash of init: %+v", r)
	}
}

// A rotation that takes a root key out of code signing says which and what that ends: releases are signed with two root keys,
// so one made before counts that signature no more. Mutations caught: the warning gone, so replacing root key 1 reads like a
// change that leaves the releases good; the warning on a change that keeps every root key; another key named than the one
// that goes.
func TestRotateWarnsWhenARootKeyStopsSigningCode(t *testing.T) {
	w := newWorkspace(t)
	if r := run(t, Env{}, "keygen", "--out", w.p("next")); r.code != 0 {
		t.Fatal(r)
	}
	b, err := trust.ReadKeyFile(w.key(1) + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := trust.ParsePublic(b)
	if err != nil {
		t.Fatal(err)
	}
	id := trust.KeyIDHex(pub)
	r := run(t, Env{}, "rotate", "--root", w.rootFile(), "--key", w.key(2), "--key", w.key(3), "--replace-root", id+"="+w.p("next.pub"), "--out", w.p("root-2.json"))
	if r.code != 0 || !strings.Contains(r.stdout, "WARNING: this root drops root key "+id+" from code signing") || strings.Count(r.stdout, "WARNING") != 1 {
		t.Errorf("replacing root key 1: %+v", r)
	}
	keep := run(t, Env{}, "rotate", "--root", w.rootFile(), "--key", w.key(1), "--key", w.key(2), "--out", w.p("keep.json"))
	if keep.code != 0 || strings.Contains(keep.stdout, "WARNING") {
		t.Errorf("a rotation that keeps every root key warns: %+v", keep)
	}
}
