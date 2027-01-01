package hostcli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

var bundleImpNow = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

const bundleImpMarker = "bundle-cli-test-content-9876543210"

// bundleImpHost is a panel host as far as the command reads it: a trust directory with a root that two keys sign for, an inbox, and a
// bundle signed by them.
type bundleImpHost struct {
	t              *testing.T
	trustDir, srv  string
	inbox, lock    string
	restore        string
	keys           []ed25519.PrivateKey
	chowned        []string
	free           uint64 // the free bytes the disk reports to the import
	inboxUID       int    // the owner the import is told the inbox has
	stdout, stderr bytes.Buffer
	asRoot         bool
	version        uint64
	root           *signv1.Root
	rootJSON       []byte
}

func newBundleImpHost(t *testing.T) *bundleImpHost {
	t.Helper()
	d := t.TempDir()
	h := &bundleImpHost{t: t, trustDir: filepath.Join(d, "trust"), srv: filepath.Join(d, "srv"), lock: filepath.Join(d, "lock"), restore: filepath.Join(d, "restore.json"), asRoot: true, free: 1 << 40, inboxUID: hostops.BundleInboxUID}
	h.inbox = filepath.Join(h.srv, "inbox")
	for _, p := range []string{h.trustDir, h.inbox} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// As an install leaves the inbox. The owner is said by the seam of env(), since a test is not the worker's user.
	if err := os.Chmod(h.inbox, 0o700); err != nil {
		t.Fatal(err)
	}
	var pubs []*signv1.PublicKey
	for i := 0; i < 2; i++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		h.keys = append(h.keys, priv)
		pubs = append(pubs, &signv1.PublicKey{KeyId: manifest.KeyID(pub), Ed25519: pub})
	}
	far := int64(1) << 40
	h.root = &signv1.Root{Version: 1, ExpiresAt: far, Keys: pubs, Threshold: 2, RootKeyIds: [][]byte{pubs[0].KeyId, pubs[1].KeyId},
		Roles: []*signv1.RoleGrant{{Role: signv1.Role_ROLE_BUNDLE, KeyIds: [][]byte{pubs[0].KeyId, pubs[1].KeyId}, Threshold: 2, ExpiresAt: far}}}
	b, err := protojson.Marshal(h.root)
	if err != nil {
		t.Fatal(err)
	}
	h.rootJSON = b
	h.version = manifest.VersionNumber(bundleImpNow.Unix())
	h.write(trust.RootFile, string(b))
	h.write(trust.VersionsFile, `{"panel":"1","node":0,"os_debs":0,"reboot_required":false}`)
	return h
}

func (h *bundleImpHost) write(name, content string) {
	h.t.Helper()
	if err := os.WriteFile(filepath.Join(h.trustDir, name), []byte(content), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

// bundle writes a signed file of kind and returns its path.
func (h *bundleImpHost) bundle(kind signv1.Kind) string {
	h.t.Helper()
	body := []byte(bundleImpMarker)
	sum := sha256.Sum256(body)
	m := &signv1.Manifest{Kind: kind, Version: h.version, MinVersion: 1, CreatedAt: bundleImpNow.Unix(), ExpiresAt: bundleImpNow.Add(24 * time.Hour).Unix(), Tag: "cli\x1b[2Jtag",
		Files: []*signv1.FileEntry{{Path: "a.txt", Sha256: sum[:], Size: uint64(len(body))}}}
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		h.t.Fatal(err)
	}
	env := &signv1.Envelope{PayloadType: manifest.ManifestPayloadType(kind), Payload: payload}
	for _, k := range h.keys {
		env.Signatures = append(env.Signatures, &signv1.Signature{KeyId: manifest.KeyID(k.Public().(ed25519.PublicKey)), Sig: ed25519.Sign(k, manifest.SigningInput(env.PayloadType, env.Payload))})
	}
	var buf bytes.Buffer
	if err := manifest.WriteArchive(&buf, env, m, func(string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }); err != nil {
		h.t.Fatal(err)
	}
	p := filepath.Join(h.t.TempDir(), "b.ctrlz")
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		h.t.Fatal(err)
	}
	return p
}

func (h *bundleImpHost) env() Env {
	h.stdout.Reset()
	h.stderr.Reset()
	euid := 1000
	if h.asRoot {
		euid = 0
	}
	e := Env{
		Stdout: &h.stdout, Stderr: &h.stderr, Now: func() time.Time { return bundleImpNow },
		Facts: func() hostcheck.Facts {
			return hostcheck.Facts{Euid: euid, OSRelease: "ID=ubuntu\nVERSION_ID=\"24.04\"\n", Arch: "amd64", PID1: "systemd"}
		},
		TrustDir:    h.trustDir,
		LockPath:    h.lock,
		RestorePath: h.restore, LockWait: 150 * time.Millisecond,
	}
	e.Ops.Paths.Srv = h.srv
	// The seam of a test that is not root: it sees the handle's file and changes nothing. The disk is a roomy one, so no test depends on
	// the machine's free space.
	e.BundleImport = func(c *hostops.BundleImportConfig) {
		c.ChownFile = func(f *os.File, uid, gid int) error {
			h.chowned = append(h.chowned, fmt.Sprintf("%s %d:%d", filepath.Base(f.Name()), uid, gid))
			return nil
		}
		c.Space = h.space
		c.Owner = func(string, os.FileInfo) (int, int, bool) { return h.inboxUID, hostops.BundleInboxUID, true }
	}
	return e
}

func (h *bundleImpHost) inboxNames() []string {
	h.t.Helper()
	ents, err := os.ReadDir(h.inbox)
	if err != nil {
		h.t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// call runs the handler itself, without the table of Run (hostcli.go), so a test holds the command and not the lookup;
// TestBundleIsInTheCommandTable holds the lookup.
func (h *bundleImpHost) call(args ...string) int {
	h.t.Helper()
	return runBundle(context.Background(), h.env(), args)
}

func TestBundleCommandRefusesBadArguments(t *testing.T) {
	h := newBundleImpHost(t)
	for _, args := range [][]string{nil, {"verify"}, {"import"}, {"verify", "a", "b"}, {"frob", "x"}, {"verify", "-x"}, {"import", ""}} {
		if got := h.call(args...); got != ExitUsage {
			t.Errorf("%v: exit %d, want %d", args, got, ExitUsage)
		}
		if !strings.Contains(h.stderr.String(), "usage:") {
			t.Errorf("%v: no usage line: %q", args, h.stderr.String())
		}
	}
}

func TestBundleVerifyPrintsTheManifestAndKeyIDsOnly(t *testing.T) {
	h := newBundleImpHost(t)
	h.asRoot = false // verify reads only, and asks for no root
	src := h.bundle(signv1.Kind_KIND_NODE)
	if got := h.call("verify", src); got != ExitOK {
		t.Fatalf("exit %d: %s", got, h.stderr.String())
	}
	out := h.stdout.String()
	for _, want := range []string{"kind:      node", fmt.Sprintf("version:   %d", h.version), "files:     1"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	for _, k := range h.keys {
		if id := hex.EncodeToString(manifest.KeyID(k.Public().(ed25519.PublicKey))); !strings.Contains(out, id) {
			t.Errorf("output lacks the key id %s", id)
		}
	}
	if strings.Contains(out, bundleImpMarker) || strings.ContainsRune(out, 0x1b) {
		t.Errorf("the output carries a file byte or a raw escape sequence: %q", out)
	}
	if len(h.inboxNames()) != 0 || len(h.chowned) != 0 {
		t.Error("verify changed the inbox")
	}
}

func TestBundleVerifyFailsWithTheReasonAndExitOne(t *testing.T) {
	h := newBundleImpHost(t)
	src := h.bundle(signv1.Kind_KIND_NODE)
	b, _ := os.ReadFile(src)
	b[bytes.Index(b, []byte(bundleImpMarker))] ^= 1
	if err := os.WriteFile(src, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if got := h.call("verify", src); got != ExitFailed || !strings.Contains(h.stderr.String(), "does not match its manifest") {
		t.Errorf("exit %d: %q", got, h.stderr.String())
	}
	if h.stdout.Len() != 0 {
		t.Errorf("a file that failed printed a verdict: %q", h.stdout.String())
	}
}

func TestBundleImportAsAnotherUserTouchesNothing(t *testing.T) {
	h := newBundleImpHost(t)
	h.asRoot = false
	if got := h.call("import", h.bundle(signv1.Kind_KIND_NODE)); got != hostcheck.CodeNotRoot {
		t.Errorf("exit %d, want %d", got, hostcheck.CodeNotRoot)
	}
	if len(h.inboxNames()) != 0 || len(h.chowned) != 0 {
		t.Error("a non-root run reached the inbox")
	}
}

// The install's seam must open the same inbox and read the same trust directory as the command, from the paths the install holds.
func TestBundleImpSeamWorksOnTheInstallPaths(t *testing.T) {
	h := newBundleImpHost(t)
	o := hostops.InstallEnv{Now: func() time.Time { return bundleImpNow }}
	o.Paths.Trust, o.Paths.Srv = h.trustDir, h.srv
	// The held inbox of an adopted panel: `ctrlz upgrade` imports into it through this seam, so the command's refusal of it must not be
	// here. Mutation: the rule asked in the code the seam runs.
	if err := os.Chmod(h.inbox, 0o750); err != nil {
		t.Fatal(err)
	}
	// Not root here, so the real fchown to 65532 may fail: what this test holds is the paths. The file is either in the inbox under its
	// hash name, or the error is the chown's, and in both cases the inbox holds no .part.
	err := bundleImpSeam(o)(context.Background(), h.bundle(signv1.Kind_KIND_NODE))
	for _, n := range h.inboxNames() {
		if strings.HasSuffix(n, ".part") {
			t.Errorf("a .part was left: %s", n)
		}
	}
	if err != nil && strings.Contains(err.Error(), "not enough free space") {
		t.Skip("the disk of this machine has less than 10 percent free: the paths are not what is under test")
	}
	if err != nil && !strings.Contains(err.Error(), "handed to the worker") {
		t.Errorf("error %v", err)
	}
	if err == nil && len(h.inboxNames()) != 1 {
		t.Errorf("inbox %v", h.inboxNames())
	}
}

// space is the Space seam of the import: a disk of 2 TiB with h.free bytes free.
func (h *bundleImpHost) space(string) (free, total uint64, err error) { return h.free, 1 << 41, nil }

// The chown of the command is the fchown on the open handle. Ops.Chown is the install's path-based chown: if it ever reached the
// import, root would chown by name a file in a directory the worker's user controls, and a link put at that name would be followed.
func TestBundleImportConfigNeverTakesTheChownByName(t *testing.T) {
	h := newBundleImpHost(t)
	e := Env{TrustDir: h.trustDir}
	e.Ops.Paths.Srv = h.srv
	e.Ops.Chown = func(string, int, int) error { t.Error("the path-based chown was called"); return nil }
	if c := bundleImpConfig(e); c.ChownFile != nil {
		t.Error("the import config took a chown from Ops.Chown; only the open handle may be chowned")
	}
	// The inbox rule must judge the kernel's owner on a real host, not one somebody says.
	if c := bundleImpConfig(e); c.Owner != nil {
		t.Error("the import config of a real run names an owner reader of its own")
	}
}

// The install's step 6 and `bundle import` must be one import, not two: opsEnv fills the real seam, and a seam a test (or the lab) gives is
// kept. If the fill is dropped, `install` ends at step 6 with "not built yet" on a real host.
func TestOpsEnvWiresTheRealBundleImport(t *testing.T) {
	if opsEnv(Env{}.withDefaults()).ImportBundle == nil {
		t.Fatal("opsEnv left ImportBundle nil: install step 6 would end as not built")
	}
	given := errors.New("the seam of the test")
	e := Env{}.withDefaults()
	e.Ops.ImportBundle = func(context.Context, string) error { return given }
	got := opsEnv(e).ImportBundle
	if got == nil {
		t.Fatal("opsEnv dropped the seam it was given")
	}
	if err := got(context.Background(), "x"); !errors.Is(err, given) {
		t.Fatalf("opsEnv replaced the seam it was given: %v", err)
	}
}

// `bundle` is a row of the command table: with no arguments it answers with its own usage and exit 2, never with the not-built answer.
func TestBundleIsInTheCommandTable(t *testing.T) {
	var out, errb bytes.Buffer
	code := Run(context.Background(), []string{"bundle"}, Env{Stdout: &out, Stderr: &errb})
	if code != ExitUsage {
		t.Fatalf("exit %d, want %d", code, ExitUsage)
	}
	text := out.String() + errb.String()
	if !strings.Contains(text, "usage:") {
		t.Errorf("no usage text: %q", text)
	}
	if strings.Contains(text, "not built yet") {
		t.Errorf("bundle still answers as a seam that is not built: %q", text)
	}
}
