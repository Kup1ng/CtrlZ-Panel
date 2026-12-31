package hostops

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"crypto/ed25519"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// bundleImpMarker is a string no other byte of a test bundle holds, so a test can find a file's content inside the archive.
const bundleImpMarker = "bundle-import-test-content-0123456789"

// bundleImpBuild writes a signed bundle file of kind and returns its path. signers nil means the role's own keys (the two root signers
// of the bundle role, the one catalog key of the catalog role); a test names others to build a file signed by the wrong role.
func bundleImpBuild(t *testing.T, k *installKit, kind signv1.Kind, version uint64, created, expires int64, signers []int) string {
	t.Helper()
	body := []byte(bundleImpMarker + "-" + kind.String())
	sum := sha256.Sum256(body)
	m := &signv1.Manifest{
		Kind: kind, Version: version, MinVersion: 1, CreatedAt: created, ExpiresAt: expires, Tag: "t",
		Files: []*signv1.FileEntry{{Path: "a.txt", Sha256: sum[:], Size: uint64(len(body))}},
	}
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	env := &signv1.Envelope{PayloadType: manifest.ManifestPayloadType(kind), Payload: payload}
	if signers == nil {
		role, _ := manifest.RoleFor(env.PayloadType)
		signers = []int{0, 1}
		if role == signv1.Role_ROLE_CATALOG {
			signers = []int{3}
		}
	}
	for _, i := range signers {
		pub := k.signers[i].Public().(ed25519.PublicKey)
		env.Signatures = append(env.Signatures, &signv1.Signature{KeyId: manifest.KeyID(pub), Sig: ed25519.Sign(k.signers[i], manifest.SigningInput(env.PayloadType, env.Payload))})
	}
	var buf bytes.Buffer
	if err := manifest.WriteArchive(&buf, env, m, func(string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), kind.String()+".ctrlz")
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

type bundleImpChown struct {
	base     string
	uid, gid int
}

// bundleImpHost makes a trust directory holding k's root and a versions.json, and an empty inbox; the chown seam records its calls and
// changes nothing, so the tests run as any user.
func bundleImpHost(t *testing.T, k *installKit, nodeFloor uint64) (BundleImportConfig, *[]bundleImpChown) {
	t.Helper()
	d := t.TempDir()
	cfg, calls := bundleImpHostAt(t, k, nodeFloor, filepath.Join(d, "trust"), filepath.Join(d, "inbox"))
	return cfg, calls
}

func bundleImpHostAt(t *testing.T, k *installKit, nodeFloor uint64, trustDir, inbox string) (BundleImportConfig, *[]bundleImpChown) {
	t.Helper()
	for _, d := range []string{trustDir, inbox} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(trustDir, trust.RootFile), k.rootBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	v := fmt.Sprintf(`{"panel":"1","node":%d,"os_debs":0,"reboot_required":false}`, nodeFloor)
	if err := os.WriteFile(filepath.Join(trustDir, trust.VersionsFile), []byte(v), 0o644); err != nil {
		t.Fatal(err)
	}
	var calls []bundleImpChown
	return BundleImportConfig{
		TrustDir: trustDir, InboxDir: inbox, Now: func() time.Time { return installNow },
		Space: bundleImpRoomy,
		ChownFile: func(f *os.File, uid, gid int) error {
			calls = append(calls, bundleImpChown{filepath.Base(f.Name()), uid, gid})
			return nil
		},
		// The inbox as an install leaves it. A test is not the worker's user and Windows gives every directory 0777, so both are said
		// here; the tests of the inbox rule below read the real modes.
		Owner: bundleImpOwner(serviceUID),
		lstat: func(p string) (os.FileInfo, error) {
			fi, err := os.Lstat(p)
			if err != nil {
				return nil, err
			}
			return bundleImpOwnDir{fi}, nil
		},
	}, &calls
}

func bundleImpOwner(uid int) func(string, os.FileInfo) (int, int, bool) {
	return func(string, os.FileInfo) (int, int, bool) { return uid, serviceUID, true }
}

type bundleImpOwnDir struct{ os.FileInfo }

func (bundleImpOwnDir) Mode() os.FileMode { return os.ModeDir | 0o700 }

func bundleImpInbox(t *testing.T, cfg BundleImportConfig) []string {
	t.Helper()
	ents, err := os.ReadDir(cfg.InboxDir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

func bundleImpHash(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

var bundleImpNow = func() (created, expires int64, version uint64) {
	return installNow.Unix(), installNow.Add(90 * 24 * time.Hour).Unix(), manifest.VersionNumber(installNow.Unix())
}

func TestBundleImportLandsInTheInbox(t *testing.T) {
	k := newInstallKit(t)
	created, expires, ver := bundleImpNow()
	src := bundleImpBuild(t, k, signv1.Kind_KIND_NODE, ver, created, expires, nil)
	cfg, chowned := bundleImpHost(t, k, ver)
	res, err := cfg.Import(context.Background(), src)
	if err != nil {
		t.Fatal(err)
	}
	want := bundleImpHash(t, src) + ".ctrlz"
	if got := bundleImpInbox(t, cfg); len(got) != 1 || got[0] != want {
		t.Fatalf("the inbox holds %v, want only %s (a <sha256>.ctrlz and no .part)", got, want)
	}
	if res.Name != want || res.Kind != "node" || res.Version != ver || res.SHA256+".ctrlz" != want {
		t.Errorf("result %+v", res)
	}
	a, _ := os.ReadFile(src)
	b, err := os.ReadFile(filepath.Join(cfg.InboxDir, want))
	if err != nil || !bytes.Equal(a, b) {
		t.Errorf("the inbox file is not the bundle file (%v)", err)
	}
	// The file went to the worker's uid and gid while it was still a .part: the worker ignores a .part, so it never meets a file it
	// cannot read.
	if len(*chowned) != 1 || (*chowned)[0].uid != 65532 || (*chowned)[0].gid != 65532 || !strings.HasSuffix((*chowned)[0].base, ".part") {
		t.Errorf("chown calls %+v, want one, 65532:65532, on the .part", *chowned)
	}
	if len(res.KeyIDs) != 2 {
		t.Errorf("key ids %v, want the two root signers", res.KeyIDs)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(filepath.Join(cfg.InboxDir, want)); fi == nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("mode %v, want 0600", fi)
		}
	}
	// The same file again is the same name: the rename replaces it, and the worker's "nothing changed" rule does the rest.
	if _, err := cfg.Import(context.Background(), src); err != nil {
		t.Fatalf("a second import of the same file: %v", err)
	}
	if got := bundleImpInbox(t, cfg); len(got) != 1 {
		t.Errorf("a second import left %v", got)
	}
}

// The operator may name a link (spec: its bytes are verified), also one whose target lies in another directory.
func TestBundleImportAcceptsALinkAsTheBundleFile(t *testing.T) {
	k := newInstallKit(t)
	created, expires, ver := bundleImpNow()
	src := bundleImpBuild(t, k, signv1.Kind_KIND_NODE, ver, created, expires, nil)
	link := filepath.Join(t.TempDir(), "link-to-node.ctrlz")
	if err := os.Symlink(src, link); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	cfg, _ := bundleImpHost(t, k, ver)
	res, err := cfg.Import(context.Background(), link)
	if err != nil {
		t.Fatalf("a link to a good bundle: %v", err)
	}
	want := bundleImpHash(t, src) + ".ctrlz"
	if got := bundleImpInbox(t, cfg); len(got) != 1 || got[0] != want || res.Name != want {
		t.Fatalf("the inbox holds %v and the result %q, want only %s (the hash name, not the link name)", got, res.Name, want)
	}
}

func TestBundleImportOfACatalogKindNeedsTheCatalogRole(t *testing.T) {
	k := newInstallKit(t)
	created, expires, ver := bundleImpNow()
	cfg, _ := bundleImpHost(t, k, 0)
	good := bundleImpBuild(t, k, signv1.Kind_KIND_FILTERS, ver, created, expires, nil)
	if _, err := cfg.Import(context.Background(), good); err != nil {
		t.Fatalf("a filters bundle signed by the catalog key: %v", err)
	}
	// Filters signed by the two bundle keys: the role does not match the kind, and the host says so before the worker sees it.
	cfg2, calls := bundleImpHost(t, k, 0)
	bad := bundleImpBuild(t, k, signv1.Kind_KIND_FILTERS, ver, created, expires, []int{0, 1})
	if _, err := cfg2.Import(context.Background(), bad); err == nil {
		t.Fatal("a filters bundle signed by the bundle role was imported")
	}
	if len(bundleImpInbox(t, cfg2)) != 0 || len(*calls) != 0 {
		t.Errorf("a refused file reached the inbox: %v", bundleImpInbox(t, cfg2))
	}
}

func TestBundleImportRefusesPanelCertsAndImagesBeforeCopying(t *testing.T) {
	k := newInstallKit(t)
	created, expires, ver := bundleImpNow()
	for _, tc := range []struct {
		name string
		kind signv1.Kind
	}{{"panel", signv1.Kind_KIND_PANEL}, {"certs", signv1.Kind_KIND_CERTS}, {"images", signv1.Kind_KIND_IMAGES}} {
		t.Run(tc.name, func(t *testing.T) {
			src := bundleImpBuild(t, k, tc.kind, ver, created, expires, nil)
			cfg, chowned := bundleImpHost(t, k, 0)
			_, err := cfg.Import(context.Background(), src)
			var refused *BundleKindRefusedError
			if !errors.As(err, &refused) || refused.Kind != tc.name {
				t.Fatalf("error %v, want the kind %q refused", err, tc.name)
			}
			if len(*chowned) != 0 || len(bundleImpInbox(t, cfg)) != 0 {
				t.Errorf("the file was copied before it was refused: chown %v, inbox %v", *chowned, bundleImpInbox(t, cfg))
			}
			// The same file verifies: the refusal is the import's, not the signature's.
			info, verr := cfg.Verify(context.Background(), src)
			if verr != nil || info.Kind != tc.name {
				t.Errorf("verify %v %+v", verr, info)
			}
		})
	}
}

func TestBundleImportRefusesBadFilesAndLeavesTheInboxEmpty(t *testing.T) {
	k := newInstallKit(t)
	created, expires, ver := bundleImpNow()
	good := func() string { return bundleImpBuild(t, k, signv1.Kind_KIND_NODE, ver, created, expires, nil) }
	mutate := func(f func(b []byte) []byte) func() string {
		return func() string {
			p := good()
			b, _ := os.ReadFile(p)
			if err := os.WriteFile(p, f(b), 0o644); err != nil {
				t.Fatal(err)
			}
			return p
		}
	}
	type tc struct {
		name  string
		file  func() string
		floor uint64
		now   time.Time
		want  string
	}
	cases := []tc{
		{"a file inside changed", mutate(func(b []byte) []byte {
			i := bytes.Index(b, []byte(bundleImpMarker))
			b[i] ^= 1
			return b
		}), 0, installNow, "does not match its manifest"},
		{"a cut file", mutate(func(b []byte) []byte { return b[:len(b)-1500] }), 0, installNow, "damaged"},
		{"bytes after the end", mutate(func(b []byte) []byte { return append(b, 'x') }), 0, installNow, "damaged"},
		{"not an archive", mutate(func(b []byte) []byte { return bytes.Repeat([]byte("garbage "), 300) }), 0, installNow, "damaged"},
		{"an empty file", mutate(func(b []byte) []byte { return nil }), 0, installNow, "damaged"},
		{"older than the host holds", good, ver + 1, installNow, "older than"},
		{"expired", good, 0, installNow.Add(100 * 24 * time.Hour), "expired"},
		{"dated ahead of the clock", good, 0, installNow.Add(-5 * 24 * time.Hour), "ahead"},
		{"a file that is not there", func() string { return filepath.Join(t.TempDir(), "nope.ctrlz") }, 0, installNow, "not readable"},
		{"a directory", func() string { return t.TempDir() }, 0, installNow, "regular file"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg, chowned := bundleImpHost(t, k, c.floor)
			cfg.Now = func() time.Time { return c.now }
			_, err := cfg.Import(context.Background(), c.file())
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want one that says %q", err, c.want)
			}
			if len(*chowned) != 0 || len(bundleImpInbox(t, cfg)) != 0 {
				t.Errorf("a refused file reached the inbox: chown %v, inbox %v", *chowned, bundleImpInbox(t, cfg))
			}
			if strings.Contains(err.Error(), bundleImpMarker) {
				t.Errorf("the error carries file bytes: %v", err)
			}
		})
	}
}

func TestBundleImportRefusesAFileSignedByAnotherRoot(t *testing.T) {
	k, other := newInstallKit(t), newInstallKit(t)
	created, expires, ver := bundleImpNow()
	src := bundleImpBuild(t, other, signv1.Kind_KIND_NODE, ver, created, expires, nil)
	cfg, chowned := bundleImpHost(t, k, 0)
	if _, err := cfg.Import(context.Background(), src); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("error %v, want the signature refusal", err)
	}
	if len(*chowned) != 0 || len(bundleImpInbox(t, cfg)) != 0 {
		t.Error("a file of another root reached the inbox")
	}
	// A host with no root file says the host is not installed instead of failing the file.
	cfg2, _ := bundleImpHost(t, k, 0)
	if err := os.Remove(filepath.Join(cfg2.TrustDir, trust.RootFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := cfg2.Import(context.Background(), src); err == nil || !strings.Contains(err.Error(), "root of trust") {
		t.Errorf("error %v", err)
	}
}

func TestBundleImportRefusesASourceThatChangesBetweenTheChecks(t *testing.T) {
	k := newInstallKit(t)
	created, expires, ver := bundleImpNow()
	for name, change := range map[string]func(p string){
		// Same size, one byte of a file differs: only the hash catches it.
		"a byte flipped": func(p string) {
			b, _ := os.ReadFile(p)
			b[bytes.Index(b, []byte(bundleImpMarker))] ^= 1
			if err := os.WriteFile(p, b, 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"a byte added": func(p string) {
			f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = f.Write([]byte{0})
			_ = f.Close()
		},
	} {
		t.Run(name, func(t *testing.T) {
			src := bundleImpBuild(t, k, signv1.Kind_KIND_NODE, ver, created, expires, nil)
			cfg, chowned := bundleImpHost(t, k, 0)
			cfg.betweenPasses = func() { change(src) }
			if _, err := cfg.Import(context.Background(), src); err == nil || !strings.Contains(err.Error(), "changed while") {
				t.Fatalf("error %v, want the change detected", err)
			}
			if len(*chowned) != 0 || len(bundleImpInbox(t, cfg)) != 0 {
				t.Errorf("a changed file reached the inbox: %v", bundleImpInbox(t, cfg))
			}
		})
	}
}

func TestBundleImportStopsWhenTheContextEnds(t *testing.T) {
	k := newInstallKit(t)
	created, expires, ver := bundleImpNow()
	src := bundleImpBuild(t, k, signv1.Kind_KIND_NODE, ver, created, expires, nil)
	cfg, _ := bundleImpHost(t, k, 0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := cfg.Import(ctx, src); !errors.Is(err, context.Canceled) {
		t.Errorf("error %v", err)
	}
	if len(bundleImpInbox(t, cfg)) != 0 {
		t.Errorf("a cancelled import left %v", bundleImpInbox(t, cfg))
	}
}

func TestBundleImportFailedChownRemovesThePart(t *testing.T) {
	k := newInstallKit(t)
	created, expires, ver := bundleImpNow()
	src := bundleImpBuild(t, k, signv1.Kind_KIND_NODE, ver, created, expires, nil)
	cfg, _ := bundleImpHost(t, k, 0)
	cfg.ChownFile = func(*os.File, int, int) error { return errors.New("operation not permitted") }
	if _, err := cfg.Import(context.Background(), src); err == nil {
		t.Fatal("an import whose chown failed was reported as done")
	}
	if got := bundleImpInbox(t, cfg); len(got) != 0 {
		t.Errorf("a failed import left %v: a file the worker cannot read must not wait in its inbox", got)
	}
}

func TestBundleVerifyChangesNothing(t *testing.T) {
	k := newInstallKit(t)
	created, expires, ver := bundleImpNow()
	src := bundleImpBuild(t, k, signv1.Kind_KIND_NODE, ver, created, expires, nil)
	cfg, chowned := bundleImpHost(t, k, 0)
	before := bundleImpHash(t, src)
	info, err := cfg.Verify(context.Background(), src)
	if err != nil {
		t.Fatal(err)
	}
	if info.Kind != "node" || info.Version != ver || info.Files != 1 || info.SHA256 != before || info.Size == 0 {
		t.Errorf("info %+v", info)
	}
	if len(*chowned) != 0 || len(bundleImpInbox(t, cfg)) != 0 || bundleImpHash(t, src) != before {
		t.Error("verify changed something")
	}
	// The key ids it prints are those of keys of the root whose signature verified, and no others.
	k0 := hex.EncodeToString(manifest.KeyID(k.signers[0].Public().(ed25519.PublicKey)))
	k1 := hex.EncodeToString(manifest.KeyID(k.signers[1].Public().(ed25519.PublicKey)))
	if len(info.KeyIDs) != 2 || info.KeyIDs[0] != k0 || info.KeyIDs[1] != k1 {
		t.Errorf("key ids %v, want %s and %s", info.KeyIDs, k0, k1)
	}
}

// The signed manifest of a set of OS packages is far over the bound of a root envelope; its signers are printed all the same.
func TestBundleSignersOfAManifestOverTheRootEnvelopeBound(t *testing.T) {
	k := newInstallKit(t)
	created, expires, ver := bundleImpNow()
	m := &signv1.Manifest{Kind: signv1.Kind_KIND_OS_DEBS, Version: ver, MinVersion: 1, CreatedAt: created, ExpiresAt: expires, Tag: "t"}
	for i := range 400 {
		m.Files = append(m.Files, &signv1.FileEntry{Path: fmt.Sprintf("pool/main/l/linux-firmware-%03d/linux-firmware-%03d_amd64.deb", i, i), Sha256: make([]byte, 32), Size: 1})
	}
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	signed := &signv1.Envelope{PayloadType: manifest.ManifestPayloadType(m.Kind), Payload: payload}
	for _, i := range []int{0, 1} {
		pub := k.signers[i].Public().(ed25519.PublicKey)
		sig := ed25519.Sign(k.signers[i], manifest.SigningInput(signed.PayloadType, signed.Payload))
		signed.Signatures = append(signed.Signatures, &signv1.Signature{KeyId: manifest.KeyID(pub), Sig: sig})
	}
	raw, err := protojson.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) <= 2*trust.MaxChainItem {
		t.Fatalf("the manifest is %d bytes, so this is not the case it is meant to be", len(raw))
	}
	root, err := trust.DecodeRoot(k.rootBytes)
	if err != nil {
		t.Fatal(err)
	}
	if got := bundleSigners(raw, root); len(got) != 2 {
		t.Fatalf("signers %v, want the two root signers", got)
	}
}

// A link at the name the file will take is replaced by the rename, never followed: what it pointed at is not written.
func TestBundleImportNeverWritesThroughALinkInTheInbox(t *testing.T) {
	k := newInstallKit(t)
	created, expires, ver := bundleImpNow()
	src := bundleImpBuild(t, k, signv1.Kind_KIND_NODE, ver, created, expires, nil)
	cfg, _ := bundleImpHost(t, k, 0)
	outside := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(outside, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	name := bundleImpHash(t, src) + ".ctrlz"
	if err := os.Symlink(outside, filepath.Join(cfg.InboxDir, name)); err != nil {
		t.Skip("no symlinks here:", err)
	}
	if _, err := cfg.Import(context.Background(), src); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(outside); string(b) != "keep" {
		t.Errorf("the file behind the link was written: %q", b)
	}
	if fi, err := os.Lstat(filepath.Join(cfg.InboxDir, name)); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("the name is not a regular file now: %v %v", fi, err)
	}
}

// A link at the inbox itself would make root write wherever it points.
func TestBundleImportRefusesAnInboxThatIsALink(t *testing.T) {
	k := newInstallKit(t)
	created, expires, ver := bundleImpNow()
	src := bundleImpBuild(t, k, signv1.Kind_KIND_NODE, ver, created, expires, nil)
	cfg, chowned := bundleImpHost(t, k, 0)
	target := t.TempDir()
	link := filepath.Join(t.TempDir(), "inbox")
	if err := os.Symlink(target, link); err != nil {
		t.Skip("no symlinks here:", err)
	}
	cfg.InboxDir = link
	if _, err := cfg.Import(context.Background(), src); err == nil {
		t.Fatal("an inbox that is a link was written into")
	}
	if ents, _ := os.ReadDir(target); len(ents) != 0 || len(*chowned) != 0 {
		t.Errorf("the target of the link holds %d entries", len(ents))
	}
	if _, err := cfg.Import(context.Background(), src); err == nil {
		t.Fatal("second try")
	}
}

// Step 6 of the install must go through this importer, with the checks of the host: the first test proves that a good release ends in
// the inbox under the names the worker reads, the second that a node bundle the host refuses ends the install with no_node_bundle.
func TestBundleImportStep6UsesTheRealImporter(t *testing.T) {
	for _, tamper := range []bool{false, true} {
		name := "a good release"
		if tamper {
			name = "a node bundle the host refuses"
		}
		t.Run(name, func(t *testing.T) {
			k := newInstallKit(t)
			env, out, comp := k.env(t, goodFacts())
			created, expires, ver := bundleImpNow()
			node := bundleImpBuild(t, k, signv1.Kind_KIND_NODE, ver, created, expires, nil)
			filters := bundleImpBuild(t, k, signv1.Kind_KIND_FILTERS, ver, created, expires, nil)
			if tamper {
				b, _ := os.ReadFile(node)
				b[bytes.Index(b, []byte(bundleImpMarker))] ^= 1
				if err := os.WriteFile(node, b, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			rel := filepath.Join(env.Paths.Opt, "current", "bundles")
			if err := os.MkdirAll(rel, 0o755); err != nil {
				t.Fatal(err)
			}
			sources := map[string]string{"node": node, "filters": filters}
			byHash := map[string]string{}
			for kind, p := range sources {
				b, _ := os.ReadFile(p)
				if err := os.WriteFile(filepath.Join(rel, fmt.Sprintf("%s-%d.ctrlz", kind, ver)), b, 0o644); err != nil {
					t.Fatal(err)
				}
				byHash[bundleImpHash(t, p)+".ctrlz"] = kind
			}
			cfg, calls := bundleImpHostAt(t, k, ver, env.Paths.Trust, filepath.Join(env.Paths.Srv, "inbox"))
			clock := installNow
			cfg.Now = func() time.Time { return clock }
			env.ImportBundle = cfg.InstallSeam()
			env.Now = func() time.Time { return clock }
			env.Sleep = func(d time.Duration) { clock = clock.Add(d) }
			env.PollEvery, env.WaitBundle = time.Second, 10*time.Second
			// The worker's view: a row for each file that is in the inbox.
			comp.rows = func() []byte {
				var rows []BundleRow
				for _, n := range bundleImpInbox(t, cfg) {
					if kind, ok := byHash[n]; ok {
						rows = append(rows, BundleRow{Kind: kind, Version: int64(ver), State: "staged"})
					}
				}
				return []byte(marshalRows(rows))
			}
			code := (&installRun{env: env}).step6(context.Background())
			got := bundleImpInbox(t, cfg)
			if tamper {
				if code != InstallNoNode || !strings.Contains(out.String(), "refused") {
					t.Fatalf("exit %d: %s", code, out.String())
				}
				// The filters bundle is good and goes on after the refusal of the first.
				if len(got) != 1 || byHash[got[0]] != "filters" {
					t.Errorf("inbox %v, want the filters bundle alone", got)
				}
				return
			}
			if code != InstallOK || len(got) != 2 || len(*calls) != 2 {
				t.Fatalf("exit %d, inbox %v, chown %d: %s", code, got, len(*calls), out.String())
			}
			for _, n := range got {
				if _, ok := byHash[n]; !ok {
					t.Errorf("%s is not the name of a bundle of the release", n)
				}
			}
		})
	}
}

// The envelope of the manifest the tests above rely on is what the worker reads: a guard that this file's builder and the reader agree.
func TestBundleImportTestBuilderMakesWhatReadArchiveReads(t *testing.T) {
	k := newInstallKit(t)
	created, expires, ver := bundleImpNow()
	p := bundleImpBuild(t, k, signv1.Kind_KIND_NODE, ver, created, expires, nil)
	b, _ := os.ReadFile(p)
	root := &signv1.Root{}
	if err := protojson.Unmarshal(k.rootBytes, root); err != nil {
		t.Fatal(err)
	}
	m, err := manifest.ReadArchive(bytes.NewReader(b), root, signv1.Kind_KIND_NODE, installNow.Unix(), func(signv1.Kind) uint64 { return 0 },
		func(string, uint64) (io.WriteCloser, error) { return bundleDiscard{}, nil })
	if err != nil || m.Version != ver {
		t.Fatalf("%v %v", m, err)
	}
}

// bundleImpRoomy is a disk of 2 TiB with 1 TiB free, so a test never depends on the free space of the machine it runs on.
func bundleImpRoomy(string) (free, total uint64, err error) { return 1 << 40, 1 << 41, nil }

// The copy is root's, and root may write into the blocks ext4 keeps back from everyone else: the room is asked before the copy, by the
// rule of the worker (the size and 10 percent of the filesystem, as a writer who is not root sees it).
func TestBundleImportRefusesWithoutRoomBeforeCopying(t *testing.T) {
	k := newInstallKit(t)
	created, expires, ver := bundleImpNow()
	p := bundleImpBuild(t, k, signv1.Kind_KIND_NODE, ver, created, expires, nil)
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name         string
		free, total  uint64
		spaceErr     error
		wantImported bool
	}{
		{"exactly the size and 10 percent", uint64(st.Size()) + 1000, 10000, nil, true},
		{"one byte short", uint64(st.Size()) + 999, 10000, nil, false},
		{"a disk with nothing free", 0, 1 << 41, nil, false},
		{"a disk that cannot be read", 1 << 40, 1 << 41, errors.New("statfs failed"), false},
		{"a disk that reports no blocks", 1 << 40, 0, nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, calls := bundleImpHost(t, k, ver)
			cfg.Space = func(string) (uint64, uint64, error) { return tc.free, tc.total, tc.spaceErr }
			_, err := cfg.Import(context.Background(), p)
			got := bundleImpInbox(t, cfg)
			if tc.wantImported {
				if err != nil || len(got) != 1 {
					t.Fatalf("err %v, inbox %v", err, got)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "not enough free space") {
				t.Fatalf("err %v, want the free-space refusal", err)
			}
			if len(got) != 0 || len(*calls) != 0 {
				t.Errorf("a refused import touched the inbox %v or chowned %d", got, len(*calls))
			}
		})
	}
}

// A bundle that the worker takes after a few polls is waited for, with the defaults that a caller who left Wait and PollEvery at zero gets
// (ten minutes, five seconds): without them the one read finds no row and the run judges the bundle that was there before (C3-R1-2).
// Mutation: removing withDefaults from Run makes the first assertion see "not taken".
func TestBundleStepWaitsForARowThatAppearsAfterSomePolls(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "node-7.ctrlz"), []byte("n"), 0o644); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	reads := 0
	c := composeFunc(func(verb string, args ...string) ([]byte, error) {
		reads++
		if reads <= 5 {
			return []byte(`[{"kind":"node","version":5,"state":"active"}]`), nil
		}
		return []byte(`[{"kind":"node","version":5,"state":"active"},{"kind":"node","version":7,"state":"staged"}]`), nil
	})
	var said []string
	b := BundleStep{Compose: c, Import: func(context.Context, string) error { return nil },
		Now: func() time.Time { return now }, Sleep: func(d time.Duration) { now = now.Add(d) },
		Say: func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) }}
	if code := b.Run(context.Background(), dir, "node"); code != InstallOK {
		t.Fatalf("exit %d", code)
	}
	if !b.nodeBundleHeld(context.Background(), 7) || b.nodeBundleHeld(context.Background(), 8) {
		t.Error("nodeBundleHeld does not tell version 7 from 8")
	}
	for _, l := range said {
		if strings.Contains(l, "not taken") {
			t.Errorf("the wait gave up: %v", said)
		}
	}
	if now.Sub(time.Unix(1000, 0)) < 5*time.Second {
		t.Errorf("no poll was waited for: %v", now.Sub(time.Unix(1000, 0)))
	}
}

type composeFunc func(verb string, args ...string) ([]byte, error)

func (f composeFunc) Do(_ context.Context, verb string, args ...string) ([]byte, error) {
	return f(verb, args...)
}

// bundleImpInboxAs gives the inbox of cfg a real mode and a said owner, and lets the rule read the directory itself.
func bundleImpInboxAs(t *testing.T, cfg *BundleImportConfig, uid int, mode os.FileMode) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("file modes and owners are read on Linux")
	}
	if err := os.Chmod(cfg.InboxDir, mode); err != nil {
		t.Fatal(err)
	}
	cfg.Owner, cfg.lstat = bundleImpOwner(uid), nil
}

// The command refuses an inbox the worker cannot empty, before a byte is copied, and takes the one doctor passes. The held inbox of an
// adopted panel (root:65532 0750, Plan.md D109) is the first row. Mutations: the rule asked after the copy; only the mode or only the
// owner judged; a rule that lets the group in (the held inbox passes); a rule that also asks for the group, which doctor does not.
func TestBundleImportRefusesAnInboxTheWorkerCannotEmpty(t *testing.T) {
	k := newInstallKit(t)
	created, expires, ver := bundleImpNow()
	p := bundleImpBuild(t, k, signv1.Kind_KIND_NODE, ver, created, expires, nil)
	for _, tc := range []struct {
		name string
		uid  int
		mode os.FileMode
		ok   bool
		why  string
	}{
		{"the held inbox", 0, 0o750, false, "owner 0:65532, want 65532"},
		{"the worker's, but the group may look", serviceUID, 0o750, false, "mode 0750, want 0700"},
		{"0700 of another user", 0, 0o700, false, "owner 0:65532, want 65532"},
		{"open to all", serviceUID, 0o777, false, "mode 0777, want 0700"},
		{"as an install leaves it", serviceUID, 0o700, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, calls := bundleImpHost(t, k, ver)
			bundleImpInboxAs(t, &cfg, tc.uid, tc.mode)
			_, err := cfg.Import(context.Background(), p)
			got := bundleImpInbox(t, cfg)
			if tc.ok {
				if err != nil || len(got) != 1 {
					t.Fatalf("err %v, inbox %v", err, got)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "nothing was copied") || !strings.Contains(err.Error(), tc.why) {
				t.Fatalf("err %v, want the inbox refusal with %q", err, tc.why)
			}
			if len(got) != 0 || len(*calls) != 0 {
				t.Errorf("a refused import touched the inbox %v or chowned %d", got, len(*calls))
			}
		})
	}
}

// With no seam the owner is the kernel's: a directory of the test's own user is not the worker's. Mutation: a nil Owner read as "the
// worker", which would pass every held host.
func TestBundleImportReadsTheRealOwnerOfTheInbox(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == serviceUID {
		t.Skip("needs a user that is not the worker's, on a system with owners")
	}
	k := newInstallKit(t)
	created, expires, ver := bundleImpNow()
	cfg, _ := bundleImpHost(t, k, ver)
	bundleImpInboxAs(t, &cfg, 0, 0o700)
	cfg.Owner = nil
	_, err := cfg.Import(context.Background(), bundleImpBuild(t, k, signv1.Kind_KIND_NODE, ver, created, expires, nil))
	if err == nil || !strings.Contains(err.Error(), "want 65532") || len(bundleImpInbox(t, cfg)) != 0 {
		t.Fatalf("err %v, inbox %v", err, bundleImpInbox(t, cfg))
	}
}

// `ctrlz upgrade` of a held host takes its release's node bundle through the seam, and its node phase goes on. Mutation: the inbox rule
// moved into the code the seam and the command share, or into BundleStep: the node bundle is "refused" and the run ends with no node.
func TestBundleStepOfAnUpgradeImportsIntoAHeldInbox(t *testing.T) {
	k := newInstallKit(t)
	created, expires, ver := bundleImpNow()
	cfg, _ := bundleImpHost(t, k, ver)
	bundleImpInboxAs(t, &cfg, 0, 0o750)
	// The real host's root writes into a 0750 directory it does not own; the test's user is the owner here, so it can as well.
	rel := t.TempDir()
	b, err := os.ReadFile(bundleImpBuild(t, k, signv1.Kind_KIND_NODE, ver, created, expires, nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rel, fmt.Sprintf("node-%d.ctrlz", ver)), b, 0o644); err != nil {
		t.Fatal(err)
	}
	// The worker's view: a row once the file is in the inbox. It can read there, so it takes the file.
	comp := composeFunc(func(string, ...string) ([]byte, error) {
		var rows []BundleRow
		if len(bundleImpInbox(t, cfg)) == 1 {
			rows = append(rows, BundleRow{Kind: "node", Version: int64(ver), State: "staged"})
		}
		return []byte(marshalRows(rows)), nil
	})
	clock := installNow
	var said strings.Builder
	code := BundleStep{Compose: comp, Import: cfg.InstallSeam(), Now: func() time.Time { return clock }, Sleep: func(d time.Duration) { clock = clock.Add(d) },
		PollEvery: time.Second, Wait: 10 * time.Second, Say: func(f string, a ...any) { fmt.Fprintf(&said, f+"\n", a...) }}.Run(context.Background(), rel, "node")
	if code != InstallOK || len(bundleImpInbox(t, cfg)) != 1 || strings.Contains(said.String(), "refused") {
		t.Fatalf("exit %d, inbox %v: %s", code, bundleImpInbox(t, cfg), said.String())
	}
}
