package rootcmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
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

var now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

type result struct {
	code        int
	stdout, err string
}

func run(t *testing.T, env Env, args ...string) result {
	t.Helper()
	var out, errb bytes.Buffer
	env.Stdout, env.Stderr = &out, &errb
	if env.Now == nil {
		env.Now = func() time.Time { return now }
	}
	if env.Stat == nil {
		env.Stat = nothingThere
	}
	code := Run(context.Background(), args, env)
	return result{code, out.String(), errb.String()}
}

func nothingThere(string) error { return fs.ErrNotExist }

// only is a machine on which the one path is there.
func only(there string) func(string) error {
	return func(p string) error {
		if p == there {
			return nil
		}
		return fs.ErrNotExist
	}
}

// workspace makes the policy and catalog public halves the way `ctrlz-host keys` does and runs `root init`.
type workspace struct {
	t   *testing.T
	dir string
}

func newWorkspace(t *testing.T) *workspace {
	t.Helper()
	w := &workspace{t: t, dir: t.TempDir()}
	for _, n := range []string{"policy", "catalog"} {
		if r := run(t, Env{}, "keygen", "--out", filepath.Join(w.dir, n+"_key")); r.code != 0 {
			t.Fatalf("keygen %s: %v", n, r)
		}
	}
	r := run(t, Env{}, "init", "--out-dir", filepath.Join(w.dir, "root"),
		"--policy-pub", w.p("policy_key.pub"), "--catalog-pub", w.p("catalog_key.pub"))
	if r.code != 0 {
		t.Fatalf("init: %+v", r)
	}
	return w
}

func (w *workspace) p(parts ...string) string {
	return filepath.Join(append([]string{w.dir}, parts...)...)
}
func (w *workspace) rootFile() string { return w.p("root", "root.json") }
func (w *workspace) key(n int) string { return w.p("root", "root-"+string(rune('0'+n))+".key") }

func TestInitMakesARootNodesAccept(t *testing.T) {
	w := newWorkspace(t)
	root, err := trust.ReadRootFile(w.rootFile())
	if err != nil {
		t.Fatal(err)
	}
	if root.Version != 1 || root.Threshold != 2 || len(root.RootKeyIds) != 3 {
		t.Fatalf("root %+v", root)
	}
	// The catalog grant is there: a first real root carries it (p6-ops 4.2 step 1).
	var hasCatalog bool
	for _, g := range root.Roles {
		hasCatalog = hasCatalog || g.Role == signv1.Role_ROLE_CATALOG
	}
	if !hasCatalog {
		t.Errorf("no catalog grant")
	}
	// The three keys sign: two of them sign a node manifest that the root verifies.
	unsigned := &signv1.Envelope{PayloadType: manifest.ManifestPayloadType(signv1.Kind_KIND_NODE)}
	m := &signv1.Manifest{Kind: signv1.Kind_KIND_NODE, Version: 1, CreatedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix()}
	unsigned.Payload, _ = proto.Marshal(m)
	b, _ := trust.EncodeEnvelope(unsigned)
	in := w.p("unsigned.json")
	if err := os.WriteFile(in, b, 0o644); err != nil {
		t.Fatal(err)
	}
	out := w.p("signed.json")
	if r := run(t, Env{}, "sign-manifest", "--root", w.rootFile(), "--kind", "node", "--key", w.key(1), "--key", w.key(3), "--out", out, in); r.code != 0 {
		t.Fatalf("sign-manifest: %+v", r)
	}
	signed, err := trust.ReadEnvelopeFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manifest.VerifyManifest(signed, root, signv1.Kind_KIND_NODE, now.Unix()); err != nil {
		t.Errorf("a manifest signed by two of the three keys: %v", err)
	}
}

// The manifest of a real bundle is far larger than a root envelope: os_debs names every package of the server that had an update, and
// the panel's names every file of the release. The first release of the machine lab stopped here with "file over its limit"
// (vmlab run 51683730640), because the unsigned manifest was read with the bound of a root envelope, 32 KiB.
func TestSignManifestTakesTheManifestOfARealBundle(t *testing.T) {
	w := newWorkspace(t)
	root, err := trust.ReadRootFile(w.rootFile())
	if err != nil {
		t.Fatal(err)
	}
	m := &signv1.Manifest{Kind: signv1.Kind_KIND_PANEL, Version: 1, CreatedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix()}
	for i := range 6000 {
		sum := sha256.Sum256([]byte{byte(i), byte(i >> 8)})
		m.Files = append(m.Files, &signv1.FileEntry{Path: fmt.Sprintf("deploy/some/directory/of/the/release/file-%05d.sql", i), Size: 1, Sha256: sum[:]})
	}
	unsigned := &signv1.Envelope{PayloadType: manifest.ManifestPayloadType(signv1.Kind_KIND_PANEL)}
	if unsigned.Payload, err = proto.Marshal(m); err != nil {
		t.Fatal(err)
	}
	b, err := trust.EncodeEnvelope(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) < 512<<10 {
		t.Fatalf("the manifest of this test is only %d bytes, so it says nothing about a large one", len(b))
	}
	in, out := w.p("large.json"), w.p("large-signed.json")
	if err := os.WriteFile(in, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if r := run(t, Env{}, "sign-manifest", "--root", w.rootFile(), "--kind", "panel", "--key", w.key(1), "--key", w.key(2), "--out", out, in); r.code != 0 {
		t.Fatalf("sign-manifest: %+v", r)
	}
	signed, err := trust.ReadManifestFile(out)
	if err != nil {
		t.Fatal(err)
	}
	got, err := manifest.VerifyManifest(signed, root, signv1.Kind_KIND_PANEL, now.Unix())
	if err != nil || len(got.Files) != len(m.Files) {
		t.Errorf("the signed manifest does not verify with its files: %v", err)
	}
	// The bound that is left is the one of the bundle file, whose reader would refuse a larger entry.
	if err := os.WriteFile(in, bytes.Repeat([]byte(" "), manifest.MaxArchiveManifest+1), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := run(t, Env{}, "sign-manifest", "--root", w.rootFile(), "--kind", "panel", "--key", w.key(1), "--key", w.key(2), "--out", w.p("no.json"), in); r.code != 1 || !strings.Contains(r.err, "over its limit") {
		t.Errorf("a manifest no bundle file can carry: %+v", r)
	}
}

func TestInitPrintsNoPrivateKeyAndTheRightHash(t *testing.T) {
	dir := t.TempDir()
	run(t, Env{}, "keygen", "--out", filepath.Join(dir, "p"))
	r := run(t, Env{}, "init", "--out-dir", filepath.Join(dir, "r"), "--policy-pub", filepath.Join(dir, "p.pub"))
	if r.code != 0 {
		t.Fatalf("%+v", r)
	}
	all := r.stdout + r.err
	if strings.Contains(all, "PRIVATE") || strings.Contains(all, "BEGIN") {
		t.Errorf("a key reached the terminal: %q", all)
	}
	b, err := os.ReadFile(filepath.Join(dir, "r", "root.json"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	if !strings.Contains(r.stdout, hex.EncodeToString(sum[:])) {
		t.Errorf("the printed hash is not the hash of root.json: %q", r.stdout)
	}
	// No key id of a private key's body: the key files' bytes do not appear in the output either.
	for _, n := range []string{"root-1.key", "root-2.key", "root-3.key"} {
		kb, _ := os.ReadFile(filepath.Join(dir, "r", n))
		if len(kb) == 0 || strings.Contains(all, strings.TrimSpace(strings.Split(string(kb), "\n")[1])) {
			t.Errorf("%s: missing, or its body was printed", n)
		}
	}
	if runtime.GOOS != "windows" {
		for _, n := range []string{"root-1.key", "root-2.key", "root-3.key"} {
			st, err := os.Stat(filepath.Join(dir, "r", n))
			if err != nil || st.Mode().Perm() != 0o600 {
				t.Errorf("%s mode %v, %v", n, st.Mode(), err)
			}
		}
	}
}

func TestOfflineRefusal(t *testing.T) {
	dir := t.TempDir()
	run(t, Env{}, "keygen", "--out", filepath.Join(dir, "p"))
	for _, m := range onlineMarks() {
		mark := m.path
		env := Env{Stat: only(mark)}
		for name, args := range map[string][]string{
			"init":   {"init", "--out-dir", filepath.Join(dir, "r"), "--policy-pub", filepath.Join(dir, "p.pub")},
			"keygen": {"keygen", "--out", filepath.Join(dir, "k")},
		} {
			r := run(t, env, args...)
			if r.code != 1 || !strings.Contains(r.err, "panel server") {
				t.Errorf("%s with %s present: %+v", name, mark, r)
			}
		}
		if _, err := os.Stat(filepath.Join(dir, "r")); err == nil {
			t.Errorf("init made its directory on a machine that looks like the panel server")
		}
		if _, err := os.Stat(filepath.Join(dir, "k")); err == nil {
			t.Errorf("keygen wrote a key on a machine that looks like the panel server")
		}
		// And the explicit override is the only way past it.
		env = Env{Stat: only(mark)}
		if r := run(t, env, "keygen", "--out", filepath.Join(dir, "k"), "--i-understand-online"); r.code != 0 {
			t.Errorf("override: %+v", r)
		}
		os.Remove(filepath.Join(dir, "k"))
		os.Remove(filepath.Join(dir, "k.pub"))
	}
}

func TestAKeyIsNeverOverwritten(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "k")
	if r := run(t, Env{}, "keygen", "--out", path); r.code != 0 {
		t.Fatal(r)
	}
	before, _ := os.ReadFile(path)
	if r := run(t, Env{}, "keygen", "--out", path); r.code == 0 {
		t.Errorf("a second keygen over the same file succeeded")
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Errorf("the key file changed")
	}
	// init into a directory that already holds a root key stops, and keeps the key.
	run(t, Env{}, "keygen", "--out", filepath.Join(dir, "p"))
	rdir := filepath.Join(dir, "r")
	if err := os.MkdirAll(rdir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rdir, "root-1.key"), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := run(t, Env{}, "init", "--out-dir", rdir, "--policy-pub", filepath.Join(dir, "p.pub")); r.code == 0 {
		t.Errorf("init over an existing key succeeded")
	}
	if b, _ := os.ReadFile(filepath.Join(rdir, "root-1.key")); string(b) != "mine" {
		t.Errorf("init overwrote an existing root key")
	}
	if _, err := os.Stat(filepath.Join(rdir, "root.json")); err == nil {
		t.Errorf("init wrote root.json after it failed on a key")
	}
}

// A public half that is left from an earlier key of the same name stops keygen before it writes: the new private key must
// not end up beside a public half of another one. Mutation caught: the look at FILE.pub gone, so that FILE is written first.
func TestKeygenWritesNothingBesideALeftPublicHalf(t *testing.T) {
	for _, left := range []string{"k.key.pub", "k.key"} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, left), []byte("of an earlier key\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		r := run(t, Env{}, "keygen", "--out", filepath.Join(dir, "k.key"))
		if r.code != 1 || !strings.Contains(r.err, left+" exists already") {
			t.Errorf("%s is there: exit %d, %q", left, r.code, r.err)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(filepath.Join(dir, left)); err != nil || string(b) != "of an earlier key\n" || len(entries) != 1 {
			t.Errorf("%s is there: the folder holds %d files and it was changed: %v", left, len(entries), err)
		}
	}
}

func TestInitRefusesBadInput(t *testing.T) {
	dir := t.TempDir()
	run(t, Env{}, "keygen", "--out", filepath.Join(dir, "p"))
	if err := os.WriteFile(filepath.Join(dir, "junk.pub"), []byte("not a key"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"no policy key":      {"init", "--out-dir", filepath.Join(dir, "a")},
		"a junk policy file": {"init", "--out-dir", filepath.Join(dir, "b"), "--policy-pub", filepath.Join(dir, "junk.pub")},
		"a private key where a public one is wanted": {"init", "--out-dir", filepath.Join(dir, "c"), "--policy-pub", filepath.Join(dir, "p")},
		"the same key as policy and catalog":         {"init", "--out-dir", filepath.Join(dir, "d"), "--policy-pub", filepath.Join(dir, "p.pub"), "--catalog-pub", filepath.Join(dir, "p.pub")},
	} {
		if r := run(t, Env{}, args...); r.code == 0 {
			t.Errorf("%s: accepted", name)
		}
		if _, err := os.Stat(args[2]); err == nil {
			t.Errorf("%s: a directory was made for a refused root", name)
		}
	}
	if r := run(t, Env{}); r.code != 2 {
		t.Errorf("no command: %d", r.code)
	}
	if r := run(t, Env{}, "bogus"); r.code != 2 {
		t.Errorf("unknown command: %d", r.code)
	}
	if r := run(t, Env{}, "init", "--out-dir"); r.code != 2 {
		t.Errorf("a flag with no value: %d", r.code)
	}
}

func TestRotateEndToEnd(t *testing.T) {
	w := newWorkspace(t)
	old, _ := trust.ReadRootFile(w.rootFile())
	out := w.p("root-2.json")
	r := run(t, Env{Now: func() time.Time { return now.AddDate(0, 6, 0) }}, "rotate", "--root", w.rootFile(), "--key", w.key(1), "--key", w.key(2), "--out", out)
	if r.code != 0 {
		t.Fatalf("%+v", r)
	}
	env, err := trust.ReadEnvelopeFile(out)
	if err != nil {
		t.Fatal(err)
	}
	next, err := manifest.VerifyRoot(env, old)
	if err != nil || next.Version != 2 {
		t.Fatalf("the written file is not a rotation the nodes accept: %v", err)
	}
	if !strings.Contains(r.stdout, "unchanged") {
		t.Errorf("the diff is not shown: %q", r.stdout)
	}
	if strings.Contains(r.stdout+r.err, "PRIVATE") {
		t.Errorf("a key reached the terminal")
	}
	// The output file is new only: a second run to the same name fails and keeps the first.
	first, _ := os.ReadFile(out)
	if r := run(t, Env{}, "rotate", "--root", w.rootFile(), "--key", w.key(1), "--key", w.key(2), "--out", out); r.code == 0 {
		t.Errorf("rotate overwrote its output")
	}
	if again, _ := os.ReadFile(out); !bytes.Equal(first, again) {
		t.Errorf("output changed")
	}
}

func TestRotateWritesNothingWhenTheKeysAreNotEnough(t *testing.T) {
	w := newWorkspace(t)
	out := w.p("root-2.json")
	cases := map[string][]string{
		"one root key":       {"--key", w.key(1)},
		"the same key twice": {"--key", w.key(1), "--key", w.key(1)},
		"the policy key":     {"--key", w.key(1), "--key", w.p("policy_key")},
		"a missing file":     {"--key", w.key(1), "--key", w.p("nope")},
	}
	for name, keys := range cases {
		args := append([]string{"rotate", "--root", w.rootFile(), "--out", out}, keys...)
		if r := run(t, Env{}, args...); r.code == 0 {
			t.Errorf("%s: rotate succeeded", name)
		}
		if _, err := os.Stat(out); err == nil {
			t.Errorf("%s: an envelope was written", name)
			os.Remove(out)
		}
	}
}

func TestRotateReplacingTwoRootKeysNeedsTheirSuccessors(t *testing.T) {
	w := newWorkspace(t)
	old, _ := trust.ReadRootFile(w.rootFile())
	for _, n := range []string{"new_a", "new_b"} {
		if r := run(t, Env{}, "keygen", "--out", w.p(n)); r.code != 0 {
			t.Fatal(r)
		}
	}
	id := func(i int) string { return hex.EncodeToString(old.RootKeyIds[i]) }
	// root-1 is old.RootKeyIds[0] (init writes them in order).
	args := []string{"rotate", "--root", w.rootFile(), "--out", w.p("r2.json"),
		"--replace-root", id(1) + "=" + w.p("new_a.pub"), "--replace-root", id(2) + "=" + w.p("new_b.pub")}
	// Signed by the two old keys only: the old threshold is met, the new root's is not.
	if r := run(t, Env{}, append(args, "--key", w.key(1), "--key", w.key(2))...); r.code == 0 {
		t.Errorf("a root whose own keys did not sign was written")
	}
	if _, err := os.Stat(w.p("r2.json")); err == nil {
		t.Errorf("a file was written for the refused rotation")
	}
	// With the successor's key it passes.
	if r := run(t, Env{}, append(args, "--key", w.key(1), "--key", w.key(2), "--key", w.p("new_a"))...); r.code != 0 {
		t.Fatalf("%+v", r)
	}
	// A malformed option is a use error.
	if r := run(t, Env{}, "rotate", "--root", w.rootFile(), "--out", w.p("y.json"), "--key", w.key(1), "--key", w.key(2), "--replace-root", "nonsense"); r.code != 2 {
		t.Errorf("--replace-root without '=': %d", r.code)
	}
}

func TestSignManifestRefusesWhatTheRootWouldNot(t *testing.T) {
	w := newWorkspace(t)
	m := &signv1.Manifest{Kind: signv1.Kind_KIND_NODE, Version: 1, CreatedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix()}
	payload, _ := proto.Marshal(m)
	write := func(name string, e *signv1.Envelope) string {
		b, _ := trust.EncodeEnvelope(e)
		p := w.p(name)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	node := write("node.json", &signv1.Envelope{PayloadType: manifest.ManifestPayloadType(signv1.Kind_KIND_NODE), Payload: payload})
	rootEnv := write("rootenv.json", &signv1.Envelope{PayloadType: manifest.TypeRoot, Payload: payload})
	out := w.p("out.json")
	cases := map[string][]string{
		"one key":                  {"--key", w.key(1), node},
		"the catalog key for code": {"--key", w.p("catalog_key"), "--key", w.p("policy_key"), node},
		"a root envelope":          {"--key", w.key(1), "--key", w.key(2), rootEnv},
	}
	for name, rest := range cases {
		args := append([]string{"sign-manifest", "--root", w.rootFile(), "--kind", "node", "--out", out}, rest...)
		if r := run(t, Env{}, args...); r.code == 0 {
			t.Errorf("%s: signed", name)
		}
		if _, err := os.Stat(out); err == nil {
			t.Errorf("%s: a file was written", name)
		}
	}
}
