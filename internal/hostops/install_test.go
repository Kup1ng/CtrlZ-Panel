package hostops

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

var installNow = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

const farFuture = int64(1) << 40

// installKit is a test trust root that grants this host's policy and catalog keys, like the root an owner signs for a host.
type installKit struct {
	rootPath          string
	rootBytes         []byte
	rootHash          string
	policyPub, catPub ed25519.PublicKey
	signers           []ed25519.PrivateKey
}

func newInstallKit(t *testing.T) *installKit {
	t.Helper()
	k := &installKit{}
	var pubs []*signv1.PublicKey
	var raw []ed25519.PublicKey
	for i := 0; i < 4; i++ {
		p, pr, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pubs = append(pubs, &signv1.PublicKey{KeyId: manifest.KeyID(p), Ed25519: p})
		raw = append(raw, p)
		k.signers = append(k.signers, pr)
	}
	k.policyPub, k.catPub = raw[2], raw[3]
	root := &signv1.Root{Version: 1, ExpiresAt: farFuture, Keys: pubs, Threshold: 2,
		RootKeyIds: [][]byte{pubs[0].KeyId, pubs[1].KeyId},
		Roles: []*signv1.RoleGrant{
			{Role: signv1.Role_ROLE_BUNDLE, KeyIds: [][]byte{pubs[0].KeyId, pubs[1].KeyId}, Threshold: 2, ExpiresAt: farFuture},
			{Role: signv1.Role_ROLE_POLICY, KeyIds: [][]byte{pubs[2].KeyId}, Threshold: 1, ExpiresAt: farFuture},
			{Role: signv1.Role_ROLE_CATALOG, KeyIds: [][]byte{pubs[3].KeyId}, Threshold: 1, ExpiresAt: farFuture},
		}}
	b, err := protojson.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	k.rootBytes = b
	k.rootPath = filepath.Join(t.TempDir(), "root.json")
	if err := os.WriteFile(k.rootPath, b, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	k.rootHash = hex.EncodeToString(sum[:])
	return k
}

// panelArchive builds and packs a signed panel release holding files, the way the release job does.
func (k *installKit) panelArchive(t *testing.T, files map[string]string) string {
	t.Helper()
	src := t.TempDir()
	for name, c := range files {
		full := filepath.Join(src, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	in, err := release.CollectDir(src)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "bundle")
	now := installNow.Unix()
	if _, err := release.BuildDir(out, release.Params{Kind: signv1.Kind_KIND_PANEL, Version: manifest.VersionNumber(now), MinVersion: 1,
		CreatedAt: now, ExpiresAt: release.ExpiryFor(signv1.Kind_KIND_PANEL, now), Tag: "t"}, in); err != nil {
		t.Fatal(err)
	}
	ub, err := os.ReadFile(release.UnsignedPath(out))
	if err != nil {
		t.Fatal(err)
	}
	env := &signv1.Envelope{}
	if err := protojson.Unmarshal(ub, env); err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{0, 1} {
		pub := k.signers[i].Public().(ed25519.PublicKey)
		env.Signatures = append(env.Signatures, &signv1.Signature{KeyId: manifest.KeyID(pub),
			Sig: ed25519.Sign(k.signers[i], manifest.SigningInput(env.PayloadType, env.Payload))})
	}
	sb, err := protojson.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, release.ManifestFile), sb, 0o644); err != nil {
		t.Fatal(err)
	}
	arch := filepath.Join(t.TempDir(), "panel.ctrlz")
	if _, err := release.Pack(release.PackOptions{Dir: out, RootPath: k.rootPath, Out: arch, Now: now}); err != nil {
		t.Fatal(err)
	}
	return arch
}

// skipWithoutPosixLinks: renaming a link over a link is the way the install switches current, and Windows refuses it; the test runs on
// the Linux host of CI, which is the only OS an install runs on.
func skipWithoutPosixLinks(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the install links need POSIX rename semantics")
	}
}

// releaseJSON writes release.json from the struct the build writes it from, so a field that changes type in release.ReleaseInfo
// changes the fixture with it (P7A6-r3-1: a hand-written text code had drifted from the number the build computes).
func releaseJSON(ver string) string {
	b, err := json.Marshal(release.ReleaseInfo{Release: ver, Code: 140, NodeVersion: 7, Secrets: []string{}, KeyDomains: []string{}})
	if err != nil {
		panic(err)
	}
	return string(b)
}

// The release.json a build writes is accepted by step 2, and a decode failure is named as one, not as a bad version.
func TestReadReleaseInfoMatchesWhatTheBuildWrites(t *testing.T) {
	write := func(content string) string {
		p := filepath.Join(t.TempDir(), "release.json")
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ri, err := readReleaseInfo(write(releaseJSON("26.12.0")))
	if err != nil || ri.Release != "26.12.0" || ri.Code != 140 {
		t.Fatalf("a release.json of the build: %+v, %v", ri, err)
	}
	// A bundle built before the code became a number carries a text code: it must fail by what it is.
	_, err = readReleaseInfo(write(`{"release":"26.12.0","code":"x"}`))
	if err == nil || !strings.Contains(err.Error(), "does not decode") {
		t.Fatalf("a text code: err = %v, want a decode error", err)
	}
}

func releaseFiles(ver string) map[string]string {
	return map[string]string{
		"release.json":            releaseJSON(ver),
		"host/ctrlz-host":         "tool",
		"bundles/node-5.ctrlz":    "n",
		"bundles/filters-3.ctrlz": "f",
		"scripts/host-compose.sh": "#!/bin/sh\n",
		"debs/placeholder":        "d",
	}
}

func goodFacts() hostcheck.InstallFacts {
	return hostcheck.InstallFacts{
		Basic: hostcheck.Facts{Euid: 0, OSRelease: "ID=ubuntu\nVERSION_ID=\"24.04\"\n", Arch: "amd64", PID1: "systemd"},
		NCPU:  4, MemKiB: hostcheck.MinMemKiB * 2, FreeDiskGiB: 200,
	}
}

// scratchPaths puts every place an install writes under one temporary directory.
func scratchPaths(t *testing.T) InstallPaths {
	t.Helper()
	d := t.TempDir()
	j := func(p ...string) string { return filepath.Join(append([]string{d}, p...)...) }
	return InstallPaths{
		Opt: j("opt"), Etc: j("etc"), Srv: j("srv"), Chrony: j("chrony"), DockerEtc: j("docker"), Netplan: j("netplan", "90-ctrlz.yaml"),
		EtcGroup: j("group"), Secrets: j("srv", "secrets"), Trust: j("etc", "trust"), RootSymlnk: j("etc", "root.json"),
		HostTool: HostPaths{StateDir: j("state")},
	}
}

type fakeComposer struct {
	calls [][]string
	rows  func() []byte
	fail  map[string]bool
	errs  map[string]error  // a verb that ends with this error (an *ExitError, say), taken before fail
	onDo  func(verb string) // runs inside a call, to stand for what happens meanwhile (a Ctrl-C)
}

func (c *fakeComposer) Do(_ context.Context, verb string, args ...string) ([]byte, error) {
	c.calls = append(c.calls, append([]string{verb}, args...))
	if c.onDo != nil {
		c.onDo(verb)
	}
	if e := c.errs[verb]; e != nil {
		return nil, e
	}
	if c.fail[verb] {
		return nil, errors.New("fake failure")
	}
	if verb == "admin" && c.rows != nil {
		return c.rows(), nil
	}
	if verb == "admin-otp" && len(args) == 3 && args[0] == "bootstrap" {
		// What the verb does: a new file at the path it was given, which must not exist.
		if _, err := os.Lstat(args[1]); err == nil {
			return nil, errors.New("fake: the output exists")
		}
		if err := os.MkdirAll(filepath.Dir(args[1]), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(args[1], []byte("new-otp\n"), 0o600); err != nil {
			return nil, err
		}
	}
	return nil, nil
}

func (k *installKit) env(t *testing.T, facts hostcheck.InstallFacts) (InstallEnv, *bytes.Buffer, *fakeComposer) {
	t.Helper()
	out := &bytes.Buffer{}
	comp := &fakeComposer{}
	return InstallEnv{
		Compose: comp, Out: out, Now: func() time.Time { return installNow },
		Facts:         func(context.Context) (hostcheck.InstallFacts, error) { return facts, nil },
		SecretsPublic: func(string) (ed25519.PublicKey, ed25519.PublicKey, error) { return k.policyPub, k.catPub, nil },
		Paths:         scratchPaths(t),
		Chown:         func(string, int, int) error { return nil },
		// No test waits in real time: step 5 waits for the NTS leaf no hub of a test writes.
		Sleep: func(time.Duration) {},
	}, out, comp
}

func TestInstallRefusalLeavesTheHostUntouched(t *testing.T) {
	k := newInstallKit(t)
	arch := k.panelArchive(t, releaseFiles("26.12.0"))
	cases := []struct {
		name string
		mut  func(*InstallConfig, *InstallEnv)
		code int
	}{
		{"root hash", func(c *InstallConfig, _ *InstallEnv) { c.RootHash = strings.Repeat("0", 64) }, hostcheck.CodeRootHash},
		{"policy grant", func(_ *InstallConfig, e *InstallEnv) {
			other, _, _ := ed25519.GenerateKey(rand.Reader)
			e.SecretsPublic = func(string) (ed25519.PublicKey, ed25519.PublicKey, error) { return other, k.catPub, nil }
		}, hostcheck.CodeGrant},
		{"catalog grant", func(_ *InstallConfig, e *InstallEnv) {
			other, _, _ := ed25519.GenerateKey(rand.Reader)
			e.SecretsPublic = func(string) (ed25519.PublicKey, ed25519.PublicKey, error) { return k.policyPub, other, nil }
		}, hostcheck.CodeGrant},
		{"archive", func(c *InstallConfig, _ *InstallEnv) {
			bad := filepath.Join(t.TempDir(), "bad.ctrlz")
			b, _ := os.ReadFile(c.Archive)
			b[600] ^= 0xff
			if err := os.WriteFile(bad, b, 0o644); err != nil {
				t.Fatal(err)
			}
			c.Archive = bad
		}, hostcheck.CodeArchive},
		{"memory", func(_ *InstallConfig, e *InstallEnv) {
			f := goodFacts()
			f.MemKiB = 1 << 20
			e.Facts = func(context.Context) (hostcheck.InstallFacts, error) { return f, nil }
		}, hostcheck.CodeResources},
		{"clock", func(_ *InstallConfig, e *InstallEnv) {
			e.Now = func() time.Time { return installNow.Add(-time.Hour) }
		}, hostcheck.CodeClock},
		// A host with a dead RTC is days behind, past the day the manifest check allows ahead: still the clock, not a failed archive.
		{"clock days behind", func(_ *InstallConfig, e *InstallEnv) {
			e.Now = func() time.Time { return installNow.Add(-5 * 24 * time.Hour) }
		}, hostcheck.CodeClock},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env, out, comp := k.env(t, goodFacts())
			cfg := InstallConfig{Archive: arch, RootFile: k.rootPath, RootHash: k.rootHash}
			c.mut(&cfg, &env)
			if code := Install(context.Background(), cfg, env); code != c.code {
				t.Fatalf("exit %d, want %d; output: %s", code, c.code, out.String())
			}
			if _, err := os.Lstat(env.Paths.Opt); err == nil {
				t.Errorf("a refused install created %s", env.Paths.Opt)
			}
			if len(comp.calls) != 0 {
				t.Errorf("a refused install ran %v", comp.calls)
			}
			if strings.Contains(out.String(), k.rootHash) {
				t.Errorf("the output names the root hash")
			}
		})
	}
}

// The system is judged before anything the caller brings (T-365): a 22.04 or 26.04 host, another machine type or a plain user hears that,
// with no root file and no keys at all. --check used to read the root file first and answer exit 1, "the root file is not readable".
//
// Mutation: read the root file, or the keys, before hostcheck.Basic.
func TestInstallJudgesTheSystemBeforeTheRootFile(t *testing.T) {
	k := newInstallKit(t)
	cases := []struct {
		name string
		mut  func(*hostcheck.Facts)
		code int
	}{
		{"22.04", func(f *hostcheck.Facts) { f.OSRelease = "ID=ubuntu\nVERSION_ID=\"22.04\"\n" }, hostcheck.CodeNotUbuntu},
		{"26.04", func(f *hostcheck.Facts) { f.OSRelease = "ID=ubuntu\nVERSION_ID=\"26.04\"\n" }, hostcheck.CodeNotUbuntu},
		{"arm64", func(f *hostcheck.Facts) { f.Arch = "arm64" }, hostcheck.CodeNotAMD64},
		{"a plain user", func(f *hostcheck.Facts) { f.Euid = 1000 }, hostcheck.CodeNotRoot},
	}
	for _, c := range cases {
		for _, check := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s check=%v", c.name, check), func(t *testing.T) {
				facts := goodFacts()
				c.mut(&facts.Basic)
				env, out, comp := k.env(t, facts)
				asked := false
				env.SecretsPublic = func(string) (ed25519.PublicKey, ed25519.PublicKey, error) {
					asked = true
					return nil, nil, errors.New("no keys")
				}
				cfg := InstallConfig{Archive: filepath.Join(t.TempDir(), "none.ctrlz"), RootFile: filepath.Join(t.TempDir(), "none.json"), RootHash: k.rootHash, CheckOnly: check}
				if code := Install(context.Background(), cfg, env); code != c.code {
					t.Fatalf("exit %d, want %d; output: %s", code, c.code, out.String())
				}
				if asked || strings.Contains(out.String(), "root file") || len(comp.calls) != 0 {
					t.Errorf("the host was refused after its files were looked at: asked for keys %v, calls %v, output %q", asked, comp.calls, out.String())
				}
			})
		}
	}
}

func TestInstallCheckOnlyChangesNothing(t *testing.T) {
	k := newInstallKit(t)
	arch := k.panelArchive(t, releaseFiles("26.12.0"))
	env, out, comp := k.env(t, goodFacts())
	cfg := InstallConfig{Archive: arch, RootFile: k.rootPath, RootHash: k.rootHash, CheckOnly: true}
	if code := Install(context.Background(), cfg, env); code != InstallOK {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	if _, err := os.Lstat(env.Paths.Opt); err == nil {
		t.Error("--check created the install directory")
	}
	if len(comp.calls) != 0 {
		t.Errorf("--check ran %v", comp.calls)
	}
}

func TestStep2UnpacksLinksAndIsRepeatable(t *testing.T) {
	skipWithoutPosixLinks(t)
	k := newInstallKit(t)
	arch := k.panelArchive(t, releaseFiles("26.12.0"))
	env, _, _ := k.env(t, goodFacts())
	root, err := trust.DecodeRoot(k.rootBytes)
	if err != nil {
		t.Fatal(err)
	}
	run := func() *installRun {
		s := &installRun{cfg: InstallConfig{Archive: arch}, env: env, root: root, rootBytes: k.rootBytes, catalogPub: k.catPub}
		if err := s.step2(context.Background()); err != nil {
			if strings.Contains(err.Error(), "symlink") || strings.Contains(err.Error(), "privilege") {
				t.Skipf("this OS cannot make the links: %v", err)
			}
			t.Fatal(err)
		}
		return s
	}
	s := run()
	for _, f := range []string{"release.json", "host/ctrlz-host", "bundles/node-5.ctrlz"} {
		if _, err := os.Stat(filepath.Join(s.relDir, filepath.FromSlash(f))); err != nil {
			t.Errorf("%s was not unpacked: %v", f, err)
		}
	}
	if v, _ := currentVersion(env.Paths.Opt); v != "26.12.0" {
		t.Errorf("current points at %q", v)
	}
	for _, f := range []string{"root.json", "versions.json"} {
		if _, err := os.Stat(filepath.Join(env.Paths.Trust, f)); err != nil {
			t.Errorf("trust/%s missing: %v", f, err)
		}
	}
	// C3-SEC-W22-4: the install seeds the min_version mark from the manifest, and a repair install of the same release keeps a higher one.
	if v, err := trust.ReadVersions(env.Paths.Trust); err != nil || v.MinVersion == 0 {
		t.Errorf("versions.json carries min_version %d (%v), want the manifest's", v.MinVersion, err)
	}
	if err := trust.UpdateVersions(env.Paths.Trust, func(v *trust.Versions) { v.MinVersion = manifest.VersionNumber(installNow.Unix()) }); err != nil {
		t.Fatal(err)
	}
	// A second run of the same release repairs it and leaves no unpack directory behind.
	run()
	if v, _ := trust.ReadVersions(env.Paths.Trust); v.MinVersion != manifest.VersionNumber(installNow.Unix()) {
		t.Errorf("a repair install lowered min_version to %d", v.MinVersion)
	}
	if ents, _ := os.ReadDir(filepath.Join(env.Paths.Opt, "releases")); len(ents) != 1 {
		t.Errorf("releases/ holds %d entries after a second run, want 1", len(ents))
	}
}

func TestStep2RefusesAnotherInstalledReleaseAndNamesUpgrade(t *testing.T) {
	skipWithoutPosixLinks(t)
	k := newInstallKit(t)
	arch := k.panelArchive(t, releaseFiles("26.12.1"))
	env, _, _ := k.env(t, goodFacts())
	if err := os.MkdirAll(filepath.Join(env.Paths.Opt, "releases", "26.12.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(env.Paths.Opt, "releases", "26.12.0"), filepath.Join(env.Paths.Opt, "current")); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	root, _ := trust.DecodeRoot(k.rootBytes)
	s := &installRun{cfg: InstallConfig{Archive: arch}, env: env, root: root, rootBytes: k.rootBytes, catalogPub: k.catPub}
	err := s.step2(context.Background())
	if err == nil || !strings.Contains(err.Error(), "upgrade") {
		t.Fatalf("got %v, want a refusal that points to upgrade", err)
	}
	if v, _ := currentVersion(env.Paths.Opt); v != "26.12.0" {
		t.Errorf("the refused install moved current to %q", v)
	}
	if _, err := os.Stat(filepath.Join(env.Paths.Trust, "root.json")); err == nil {
		t.Error("the refused install wrote the trust directory")
	}
}

func TestSkipBundleHoldsNonFailedRowsAtOrAboveTheVersion(t *testing.T) {
	f := bundleFile{Kind: "node", Version: 5}
	cases := []struct {
		rows []BundleRow
		skip bool
	}{
		{nil, false},
		{[]BundleRow{{Kind: "node", Version: 5, State: "staged"}}, true},
		{[]BundleRow{{Kind: "node", Version: 6, State: "active"}}, true},
		{[]BundleRow{{Kind: "node", Version: 4, State: "active"}}, false},
		{[]BundleRow{{Kind: "node", Version: 5, State: "failed"}}, false},
		{[]BundleRow{{Kind: "xray", Version: 9, State: "active"}}, false},
	}
	for i, c := range cases {
		if got := SkipBundle(f, c.rows); got != c.skip {
			t.Errorf("case %d: skip=%v, want %v", i, got, c.skip)
		}
	}
}

func marshalRows(rows []BundleRow) string {
	var b strings.Builder
	b.WriteString("[")
	for i, r := range rows {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"kind":"` + r.Kind + `","version":` + strconv.FormatInt(r.Version, 10) + `,"state":"` + r.State + `","error_code":"` + r.ErrorCode + `"}`)
	}
	b.WriteString("]")
	return b.String()
}

// step6Rig runs step 6 over a release directory holding two bundles. The worker takes an imported file after takeAfter polls of
// the rows (a negative value: never). A fake clock makes the ten minutes of the wait instant.
func step6Rig(t *testing.T, held []BundleRow, takeAfter int, importErr error) (int, string, []string) {
	t.Helper()
	k := newInstallKit(t)
	env, out, comp := k.env(t, goodFacts())
	rel := filepath.Join(env.Paths.Opt, "current", "bundles")
	if err := os.MkdirAll(rel, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"node-5.ctrlz", "filters-3.ctrlz", "notes.txt", "bad.ctrlz"} {
		if err := os.WriteFile(filepath.Join(rel, n), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rows := append([]BundleRow(nil), held...)
	var imported []string
	pending := map[string]int{} // a kind taken from the worker's view after this many polls
	versions := map[string]int64{"node": 5, "filters": 3}
	comp.rows = func() []byte {
		for kind, n := range pending {
			if n <= 0 {
				rows = append(rows, BundleRow{Kind: kind, Version: versions[kind], State: "staged"})
				delete(pending, kind)
				continue
			}
			pending[kind] = n - 1
		}
		return []byte(marshalRows(rows))
	}
	env.ImportBundle = func(_ context.Context, file string) error {
		if importErr != nil {
			return importErr
		}
		imported = append(imported, filepath.Base(file))
		kind, _, _ := strings.Cut(strings.TrimSuffix(filepath.Base(file), ".ctrlz"), "-")
		if takeAfter >= 0 {
			pending[kind] = takeAfter
		}
		return nil
	}
	clock := installNow
	env.Now = func() time.Time { return clock }
	env.Sleep = func(d time.Duration) { clock = clock.Add(d) }
	env.PollEvery = time.Second
	env.WaitBundle = 10 * time.Second
	s := &installRun{env: env}
	code := s.step6(context.Background())
	return code, out.String(), imported
}

func TestStep6ImportsInOrderAndWaitsForTheWorker(t *testing.T) {
	code, out, imported := step6Rig(t, nil, 2, nil)
	if code != InstallOK {
		t.Fatalf("exit %d: %s", code, out)
	}
	if len(imported) != 2 || imported[0] != "node-5.ctrlz" || imported[1] != "filters-3.ctrlz" {
		t.Errorf("imported %v, want the node bundle first and nothing else", imported)
	}
}

func TestStep6SkipsWhatTheHostHoldsAlready(t *testing.T) {
	code, out, imported := step6Rig(t, []BundleRow{{Kind: "node", Version: 5, State: "active"}, {Kind: "filters", Version: 3, State: "staged"}}, 1, nil)
	if code != InstallOK || len(imported) != 0 {
		t.Fatalf("exit %d, imported %v: %s", code, imported, out)
	}
}

func TestStep6WithoutANodeBundleEndsWithItsOwnCode(t *testing.T) {
	code, out, _ := step6Rig(t, nil, 1, errors.New("refused by the verifier"))
	if code != InstallNoNode || !strings.Contains(out, "no_node_bundle") {
		t.Fatalf("exit %d, output %q", code, out)
	}
}

func TestStep6AWorkerThatNeverTakesTheFileEndsAfterTheWait(t *testing.T) {
	code, out, _ := step6Rig(t, nil, -1, nil)
	if code != InstallNoNode || !strings.Contains(out, "not taken by the worker") {
		t.Fatalf("exit %d, output %q", code, out)
	}
}

func TestStep6WithoutTheImportSeamSaysSoAndStops(t *testing.T) {
	k := newInstallKit(t)
	env, out, comp := k.env(t, goodFacts())
	rel := filepath.Join(env.Paths.Opt, "current", "bundles")
	if err := os.MkdirAll(rel, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rel, "node-5.ctrlz"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	comp.rows = func() []byte { return []byte("[]") }
	s := &installRun{env: env}
	if code := s.step6(context.Background()); code != InstallNotBuilt || !strings.Contains(out.String(), "not built") {
		t.Fatalf("exit %d: %s", code, out.String())
	}
}

func TestChronyConfNamesTheOwnersServers(t *testing.T) {
	got := ChronyConf("local stratum 10 orphan\n", []string{"ntp1.example", "ntp2.example"})
	for _, w := range []string{"local stratum 10 orphan", "server ntp1.example iburst", "server ntp2.example iburst"} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in %q", w, got)
		}
	}
}

// An install run again must not take away the earlier one-time password before the operator has read it (O10-r2-1): the file stays
// when the admin exists already, and is replaced only by a password that was made.
func TestStep7KeepsTheEarlierPasswordFileWhenTheAdminExists(t *testing.T) {
	for _, exists := range []bool{true, false} {
		k := newInstallKit(t)
		env, _, comp := k.env(t, goodFacts())
		out := filepath.Join(env.Paths.Etc, "bootstrap-password")
		if err := os.MkdirAll(env.Paths.Etc, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(out, []byte("old-otp\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if exists {
			comp.errs = map[string]error{"admin-otp": &ExitError{Name: "sh", Code: AdminExistsCode}}
		}
		if err := (&installRun{env: env, cfg: InstallConfig{AdminUsername: "labadmin"}}).step7(context.Background()); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(out)
		want := "new-otp\n"
		if exists {
			want = "old-otp\n"
		}
		if string(b) != want {
			t.Errorf("exists=%v: the password file holds %q, want %q", exists, b, want)
		}
		if _, err := os.Lstat(out + ".new"); err == nil {
			t.Errorf("exists=%v: the temporary file is left", exists)
		}
	}
}

// Step 7 may call an admin that exists already no failure, and nothing else: the first install of 26.12 ended with exit 0 and no
// admin because every error of admin-bootstrap was read as "it exists already".
func TestStep7SeparatesAnAdminThatExistsFromAFailure(t *testing.T) {
	cases := []struct {
		name    string
		err     error
		wantErr bool
		say     string
	}{
		{"created", nil, false, "one-time password is in"},
		{"exists already", &ExitError{Name: "sh", Code: AdminExistsCode}, false, "exists already"},
		{"another exit code", &ExitError{Name: "sh", Code: 1}, true, ""},
		{"not an exit at all", errors.New("hostexec: sh did not start"), true, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			k := newInstallKit(t)
			env, out, comp := k.env(t, goodFacts())
			if c.err != nil {
				comp.errs = map[string]error{"admin-otp": c.err}
			}
			err := (&installRun{env: env, cfg: InstallConfig{AdminUsername: "labadmin"}}).step7(context.Background())
			if (err != nil) != c.wantErr {
				t.Fatalf("err %v, want error %v; output %s", err, c.wantErr, out.String())
			}
			if c.say != "" && !strings.Contains(out.String(), c.say) {
				t.Errorf("output %q lacks %q", out.String(), c.say)
			}
			if strings.Contains(out.String(), "one-time password is in") != (c.err == nil) {
				t.Errorf("the one-time password line is shown for the wrong case: %s", out.String())
			}
		})
	}
}

// A netplan override that netplan refuses is taken away again, so a second run does not skip the apply over a file that was never
// accepted and a reboot does not run netplan generate on it (O10-r1-2, O10-r1-10).
func TestRefusedNetplanOverrideIsNotLeftOnDisk(t *testing.T) {
	h, _ := ParseHostFile(sampleHostFile)
	// "unapplied" is a file a killed run wrote and netplan never accepted: it has no marker, so it is no state to go back to (O10-r2-3).
	for _, before0 := range []string{"none", "accepted", "unapplied"} {
		hadBefore := before0 != "none"
		k := newInstallKit(t)
		env, _, _ := k.env(t, goodFacts())
		run := &fakeRun{netplanFails: 1}
		env.Run = run
		const before = "# an earlier accepted override\n"
		if hadBefore {
			if err := os.MkdirAll(filepath.Dir(env.Paths.Netplan), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(env.Paths.Netplan, []byte(before), 0o600); err != nil {
				t.Fatal(err)
			}
			if before0 == "accepted" {
				if err := os.MkdirAll(env.Paths.HostTool.StateDir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(env.Paths.HostTool.StateDir, netplanAppliedFile), []byte(sha([]byte(before))), 0o644); err != nil {
					t.Fatal(err)
				}
			}
		}
		s := &installRun{env: env}
		if err := s.applyNetplan(context.Background(), h); err == nil {
			t.Fatal("a refused override was no error")
		}
		got, err := os.ReadFile(env.Paths.Netplan)
		switch {
		case before0 == "accepted" && (err != nil || string(got) != before):
			t.Errorf("the earlier accepted file was not put back: %q, %v", got, err)
		case before0 != "accepted" && err == nil:
			t.Errorf("the refused override is still in place: %q", got)
		}
		if run.count("netplan apply") != 2 {
			t.Errorf("netplan applied %d times: the state before the override must be applied again", run.count("netplan apply"))
		}
		// The next run writes and applies the override again instead of finding it "already there".
		if err := s.applyNetplan(context.Background(), h); err != nil {
			t.Fatalf("the repeat run: %v", err)
		}
		if b, _ := os.ReadFile(env.Paths.Netplan); string(b) != RenderNetplan(h, nil) {
			t.Error("the repeat run did not write the override")
		}
		if run.count("netplan apply") != 3 {
			t.Errorf("the repeat run did not apply: %d applies", run.count("netplan apply"))
		}
	}
}

// A repair install is verified against the root the operator typed. When a newer root is installed (a rotation may have retired
// the keys of the old one) the old root is refused before the archive is read, and nothing of the host is touched (O10-r1-5).
func TestInstallRefusesARootOlderThanTheInstalledOne(t *testing.T) {
	k := newInstallKit(t)
	arch := k.panelArchive(t, releaseFiles("26.12.0"))
	env, out, comp := k.env(t, goodFacts())
	newer := &signv1.Root{}
	if err := protojson.Unmarshal(k.rootBytes, newer); err != nil {
		t.Fatal(err)
	}
	newer.Version++
	nb, err := protojson.Marshal(newer)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(env.Paths.Trust, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(env.Paths.Trust, "root.json"), nb, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := InstallConfig{Archive: arch, RootFile: k.rootPath, RootHash: k.rootHash}
	if code := Install(context.Background(), cfg, env); code != hostcheck.CodeRootHash || !strings.Contains(out.String(), "older") {
		t.Fatalf("exit %d, output %q", code, out.String())
	}
	if _, err := os.Lstat(env.Paths.Opt); err == nil {
		t.Error("a refused install created the release directory")
	}
	if len(comp.calls) != 0 {
		t.Errorf("a refused install ran %v", comp.calls)
	}
	// The same root as the installed one is no refusal: a repair with the current root passes step 1.
	cfg.CheckOnly = true
	if err := os.WriteFile(filepath.Join(env.Paths.Trust, "root.json"), k.rootBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if code := Install(context.Background(), cfg, env); code != InstallOK {
		t.Fatalf("a repair with the installed root: exit %d: %s", code, out.String())
	}
}

// A failed row of the same kind and version, left by an earlier run, is let through by SkipBundle. Step 6 must wait for the row the
// new import makes and not report the old failure at once (O10-r1-16).
func TestStep6DoesNotTakeAnOldFailedRowForTheNewImport(t *testing.T) {
	old := BundleRow{Kind: "node", Version: 5, State: "failed", ErrorCode: "bad_signature"}
	code, out, imported := step6Rig(t, []BundleRow{old}, 3, nil)
	if code != InstallOK {
		t.Fatalf("exit %d: %s", code, out)
	}
	if len(imported) == 0 || imported[0] != "node-5.ctrlz" {
		t.Fatalf("imported %v", imported)
	}
	if strings.Contains(out, "bad_signature") {
		t.Errorf("the old failure was reported for the new import: %s", out)
	}
	if !strings.Contains(out, "node 5: staged") {
		t.Errorf("the wait did not end on the new row: %s", out)
	}
}

// Step 2 asks for umask 022 and puts the old one back; the real call is the system's (a test file may not import syscall).
func TestStep2RunsUnderUmask022AndRestoresTheOldOne(t *testing.T) {
	k := newInstallKit(t)
	arch := k.panelArchive(t, releaseFiles("26.12.0"))
	env, _, _ := k.env(t, goodFacts())
	cur := 0o077 // root's own umask
	var seen []int
	env.Umask = func(m int) int { old := cur; cur = m; seen = append(seen, m); return old }
	root, err := trust.DecodeRoot(k.rootBytes)
	if err != nil {
		t.Fatal(err)
	}
	s := &installRun{cfg: InstallConfig{Archive: arch}, env: env, root: root, rootBytes: k.rootBytes, catalogPub: k.catPub}
	if err := s.step2(context.Background()); err != nil {
		t.Skipf("step 2 does not run on this OS: %v", err)
	}
	if len(seen) != 2 || seen[0] != 0o022 || seen[1] != 0o077 || cur != 0o077 {
		t.Fatalf("umask calls %o, now %o: want 022 and then the old 077", seen, cur)
	}
}

// A run killed after the override was written and before `netplan apply` leaves a file equal to the render. The next run must still
// apply it, and a run after a successful apply must not apply again (O10-r1-6 of round 2).
func TestNetplanOverrideWrittenButNeverAppliedIsAppliedByTheNextRun(t *testing.T) {
	h, _ := ParseHostFile(sampleHostFile)
	k := newInstallKit(t)
	env, _, _ := k.env(t, goodFacts())
	run := &fakeRun{}
	env.Run = run
	if err := os.MkdirAll(filepath.Dir(env.Paths.Netplan), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env.Paths.Netplan, []byte(RenderNetplan(h, nil)), 0o600); err != nil { // the killed run's file
		t.Fatal(err)
	}
	s := &installRun{env: env}
	if err := s.applyNetplan(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	if run.count("netplan apply") != 1 {
		t.Fatalf("the written but never applied override was applied %d times", run.count("netplan apply"))
	}
	if err := s.applyNetplan(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	if run.count("netplan apply") != 1 {
		t.Fatalf("an override that was applied was applied again: %d applies", run.count("netplan apply"))
	}
	// A changed host file renders another override, which is written and applied.
	h2, _ := ParseHostFile(sampleHostFile + "resolver 10.0.0.54\n")
	if err := s.applyNetplan(context.Background(), h2); err != nil {
		t.Fatal(err)
	}
	if run.count("netplan apply") != 2 {
		t.Fatalf("a changed override was not applied: %d applies", run.count("netplan apply"))
	}
}

// A run killed between the verb and the rename leaves bootstrap-password.new, the only copy of the new admin's password. The next
// install does not delete it: when the admin exists it becomes bootstrap-password, when the verb makes a new admin it is dropped, and
// when the verb fails it is put back (O10-r3-1).
func TestStep7KeepsAPasswordAnInterruptedRunLeft(t *testing.T) {
	cases := []struct {
		name     string
		err      error
		wantErr  bool
		wantOut  string // bootstrap-password afterwards
		wantLeft string // bootstrap-password.new afterwards, "" for none
	}{
		{"admin exists", &ExitError{Name: "sh", Code: AdminExistsCode}, false, "left-otp\n", ""},
		{"admin made now", nil, false, "new-otp\n", ""},
		{"verb fails", &ExitError{Name: "sh", Code: 1}, true, "old-otp\n", "left-otp\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			k := newInstallKit(t)
			env, out, comp := k.env(t, goodFacts())
			pw := filepath.Join(env.Paths.Etc, "bootstrap-password")
			if err := os.MkdirAll(env.Paths.Etc, 0o755); err != nil {
				t.Fatal(err)
			}
			for path, text := range map[string]string{pw: "old-otp\n", pw + ".new": "left-otp\n"} {
				if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if c.err != nil {
				comp.errs = map[string]error{"admin-otp": c.err}
			}
			err := (&installRun{env: env, cfg: InstallConfig{AdminUsername: "labadmin"}}).step7(context.Background())
			if (err != nil) != c.wantErr {
				t.Fatalf("err %v, want error %v; output %s", err, c.wantErr, out.String())
			}
			if b, _ := os.ReadFile(pw); string(b) != c.wantOut {
				t.Errorf("bootstrap-password holds %q, want %q", b, c.wantOut)
			}
			b, _ := os.ReadFile(pw + ".new")
			if string(b) != c.wantLeft {
				t.Errorf("the left file holds %q, want %q", b, c.wantLeft)
			}
			if _, err := os.Lstat(pw + ".interrupted"); err == nil {
				t.Error("the file put aside is left")
			}
		})
	}
}

// A run killed after it put bootstrap-password.new aside and before it restored or promoted it leaves only
// bootstrap-password.interrupted. The next install takes it up again instead of answering "no password was made" (O10-r4-1).
func TestStep7TakesUpAPasswordLeftAside(t *testing.T) {
	cases := []struct {
		name     string
		err      error
		wantErr  bool
		wantOut  string // bootstrap-password afterwards, "" for none
		wantLeft string // bootstrap-password.new afterwards, "" for none
	}{
		{"admin exists", &ExitError{Name: "sh", Code: AdminExistsCode}, false, "aside-otp\n", ""},
		{"admin made now", nil, false, "new-otp\n", ""},
		{"verb fails", &ExitError{Name: "sh", Code: 1}, true, "", "aside-otp\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			k := newInstallKit(t)
			env, out, comp := k.env(t, goodFacts())
			pw := filepath.Join(env.Paths.Etc, "bootstrap-password")
			if err := os.MkdirAll(env.Paths.Etc, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(pw+".interrupted", []byte("aside-otp\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if c.err != nil {
				comp.errs = map[string]error{"admin-otp": c.err}
			}
			err := (&installRun{env: env, cfg: InstallConfig{AdminUsername: "labadmin"}}).step7(context.Background())
			if (err != nil) != c.wantErr {
				t.Fatalf("err %v, want error %v; output %s", err, c.wantErr, out.String())
			}
			if b, _ := os.ReadFile(pw); string(b) != c.wantOut {
				t.Errorf("bootstrap-password holds %q, want %q", b, c.wantOut)
			}
			if b, _ := os.ReadFile(pw + ".new"); string(b) != c.wantLeft {
				t.Errorf("the left file holds %q, want %q", b, c.wantLeft)
			}
			if _, err := os.Lstat(pw + ".interrupted"); err == nil {
				t.Error("the file put aside is left")
			}
		})
	}
}

// What the install writes into compose.env is what a restore must leave as this host has it (restore.installOwned reads
// InstallOwnedEnvKeys). The two are compared both ways with every flag that adds a line set, so neither can drift from the other.
// Mutations: add a line to envLines and not to InstallOwnedEnvKeys; drop CLAIM_HOST, or another key, from InstallOwnedEnvKeys.
func TestEveryLineTheInstallWritesIsOneItOwns(t *testing.T) {
	s := &installRun{cfg: InstallConfig{HubHosts: []string{"hub.example.ir"}, PanelHost: "panel.example.ir", AdminHost: "admin.example.ir"},
		env: InstallEnv{Paths: scratchPaths(t)}}
	var written []string
	for _, ln := range s.envLines(HostFile{}) {
		k, _, ok := strings.Cut(ln, "=")
		if !ok {
			t.Fatalf("a line with no key: %q", ln)
		}
		written = append(written, k)
	}
	owned := InstallOwnedEnvKeys()
	slices.Sort(written)
	slices.Sort(owned)
	if !slices.Equal(written, owned) {
		t.Errorf("the install writes %v and owns %v", written, owned)
	}
}

// A release install is the only writer of compose.env before the first domain-apply, so the claim host must be in it (D82): without
// the line Compose serves the claim link on verify.localhost, and the daily certificate step finds the hosts not applied and ends
// without a change. The files are the release's own example and profile.
// Mutations: drop the CLAIM_HOST line of envLines; derive it from the admin host; append it beside an older one.
func TestAFreshComposeEnvCarriesTheClaimHostOfThePanelHost(t *testing.T) {
	env := InstallEnv{Paths: scratchPaths(t), MemKiB: hostcheck.MinMemKiB}
	dir := filepath.Join(env.Paths.Opt, "current", "deploy", "compose")
	for _, f := range []string{".env.example", filepath.Join("profiles", "small.env")} {
		b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "compose", f))
		if err != nil {
			t.Fatal(err)
		}
		if err := mkdirWrite(filepath.Join(dir, f), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for panel, claim := range map[string]string{"panel.example.ir": "verify.example.ir", "cp.example.ir": "verify.cp.example.ir"} {
		s := &installRun{cfg: InstallConfig{PanelHost: panel, AdminHost: "admin.example.ir", Profile: "small"}, env: env}
		text, err := s.composeEnv(HostFile{})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(text, "CLAIM_HOST=") != 1 || !strings.Contains(text, "\nCLAIM_HOST="+claim+"\n") || !strings.Contains(text, "\nCTRLZ_PANEL_HOST="+panel+"\n") {
			t.Errorf("--panel-host %s: the fresh compose.env lacks CLAIM_HOST=%s", panel, claim)
		}
		// A run over an existing file replaces the line, as dirsAndEnv does.
		again, _ := ReplaceEnvLines(strings.ReplaceAll(text, "CLAIM_HOST="+claim, "CLAIM_HOST=verify.old.example"), s.envLines(HostFile{}))
		if strings.Count(again, "CLAIM_HOST=") != 1 || !strings.Contains(again, "CLAIM_HOST="+claim+"\n") {
			t.Errorf("--panel-host %s: a second run did not put CLAIM_HOST=%s back once", panel, claim)
		}
	}
}

// The name of the override's definition is the one netplan gives the interface, not the interface's own: under another name the file is a
// second definition with no address, and the first lab run of a whole install lost its panel to it (O18, base 4).
func TestNetplanOverrideGoesUnderTheNameOfTheDefinition(t *testing.T) {
	const status = `{"netplan-global-state": {"online": true, "nameservers": {"addresses": ["10.0.0.53"]}},
		"lo": {"index": 1, "type": "ethernet"},
		"eth0": {"index": 2, "type": "ethernet", "backend": "networkd", "id": "nic0", "addresses": [{"203.0.113.10": {"prefix": 24}}]},
		"eth1": {"index": 3, "type": "ethernet", "backend": "networkd", "id": "eth1"},
		"eth2": {"index": 4, "type": "ethernet", "backend": "networkd", "id": "all"},
		"eth3": {"index": 5, "type": "ethernet", "backend": "networkd", "id": "all"},
		"eth4": {"index": 6, "type": "ethernet", "backend": "networkd", "id": "a: {b}\\n"},
		"docker0": {"index": 7, "type": "bridge"}}`
	h, _ := ParseHostFile(sampleHostFile)
	k := newInstallKit(t)
	env, _, _ := k.env(t, goodFacts())
	run := &fakeRun{netplanStatus: status}
	env.Run = run
	s := &installRun{env: env}
	for range 2 { // the second run finds the file applied
		if err := s.applyNetplan(context.Background(), h); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(env.Paths.Netplan)
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	if !strings.Contains(got, "\n    \"nic0\": # eth0\n      dhcp4-overrides:\n") || strings.Contains(got, "\n    eth0:") {
		t.Errorf("eth0 is carried by the definition nic0:\n%s", got)
	}
	if !strings.Contains(got, "\n    eth1:\n      dhcp4: false\n") {
		t.Errorf("eth1 is its own definition:\n%s", got)
	}
	if run.count("netplan apply") != 1 {
		t.Errorf("%d applies for one override", run.count("netplan apply"))
	}
	carries, err := parseNetplanDefs([]byte(status))
	if err != nil || len(carries) != 5 || carries["eth0"] != (netplanDef{id: "nic0", kind: "ethernet"}) || !carries["eth2"].shared || carries["eth1"].shared {
		t.Errorf("definitions %+v, %v", carries, err)
	}
	for _, bad := range []string{`{"eth0": 7}`, `{"eth0": {"id": 7}}`, `{"eth0": {"type": "ethernet"}}`} {
		if d, err := parseNetplanDefs([]byte(bad)); err != nil || len(d) != 0 {
			t.Errorf("%q gives definitions %v, %v", bad, d, err)
		}
	}
}

// A bond, bridge or VLAN definition is repeated in its own section: netplan refuses one that changes its type, and `install` stopped
// there on every run. An interface netplan does not name stays an ethernet, whatever it is, and so does the veth of a container.
func TestNetplanOverrideStandsInTheSectionOfTheDefinition(t *testing.T) {
	h, fails := ParseHostFile("uplink4 bond0 203.0.113.10/24 203.0.113.1\nstatic4 br0 addr 10.0.0.2/24\nstatic4 eth9 addr 10.0.2.2/24\n" +
		"static4 vl7 addr 10.0.1.2/24\nstatic4 br1 addr 10.0.3.2/24\n")
	if len(fails) != 0 {
		t.Fatal(fails)
	}
	carries, err := parseNetplanDefs([]byte(`{"bond0": {"type": "bond", "id": "bond0"}, "br0": {"type": "bridge", "id": "lan"},
		"vl7": {"type": "vlan", "id": "vl7"}, "eth9": {"type": "virtual-ethernet", "id": "eth9"}, "br1": {"type": "bridge"}}`))
	if err != nil {
		t.Fatal(err)
	}
	got := RenderNetplan(h, carries)
	want := []string{"\n  ethernets:\n    br1:\n", "\n    eth9:\n", "\n  bonds:\n    bond0:\n", "\n  bridges:\n    \"lan\": # br0\n", "\n  vlans:\n    vl7:\n"}
	at := 0
	for _, w := range want {
		i := strings.Index(got[at:], w)
		if i < 0 {
			t.Fatalf("no %q after byte %d:\n%s", w, at, got)
		}
		at += i + 1
	}
	for _, head := range netplanSections() {
		if strings.Count(got, "\n  "+head+":\n") != 1 {
			t.Errorf("the heading %s must stand once:\n%s", head, got)
		}
	}
}

// Nothing is written when the override can not stand where the definition is: netplan not answering, a definition other interfaces
// share, and a name that is not repeated. Each was written under the interface's name, a second definition of it, which cuts the host
// off or is not in force at all.
func TestNetplanOverrideIsNotWrittenWithoutAPlaceForIt(t *testing.T) {
	for _, c := range []struct {
		name   string
		status string
		fails  bool
		want   []string
	}{
		{"netplan status fails", "", true, []string{"`netplan status` failed"}},
		{"an answer that does not read", "{", false, []string{"does not read"}},
		{"a shared definition", `{"eth0": {"type": "ethernet", "id": "zz-all"}, "eth7": {"type": "ethernet", "id": "zz-all"}}`, false,
			[]string{`"zz-all"`, "eth0", "carries other interfaces"}},
		{"a shared definition of a second interface", `{"eth0": {"id": "eth0"}, "eth1": {"id": "all"}, "eth7": {"id": "all"}}`, false, []string{`"all"`, "eth1"}},
		{"a name not repeated", `{"eth0": {"id": "eth0"}, "eth1": {"type": "ethernet", "id": "a: {b}"}}`, false, []string{`"a: {b}"`, "eth1", "plain name"}},
		// The override alone would take an uplink netplan does not manage over and leave it with no address.
		{"an uplink netplan does not manage", `{"eth0": {"type": "ethernet"}, "eth1": {"id": "eth1"}}`, false, []string{"does not manage eth0", "/etc/netplan"}},
		{"an uplink of a type with no section", `{"eth0": {"type": "tunnel", "id": "he6"}}`, false, []string{`"he6"`, "eth0", `"tunnel"`}},
	} {
		h, _ := ParseHostFile(sampleHostFile)
		k := newInstallKit(t)
		env, _, _ := k.env(t, goodFacts())
		run := &fakeRun{netplanStatus: c.status, netplanStatusFails: c.fails}
		env.Run = run
		err := (&installRun{env: env}).applyNetplan(context.Background(), h)
		if err == nil {
			t.Errorf("%s: no error", c.name)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: the error %q does not say %q", c.name, err, w)
			}
		}
		if _, stat := os.Stat(env.Paths.Netplan); !os.IsNotExist(stat) || run.count("netplan apply") != 0 {
			t.Errorf("%s: the override was written (%v) or applied %d times", c.name, stat, run.count("netplan apply"))
		}
	}
}

// S51-1-5: the look after the apply holds only what stood before, so a wrong address on a static4 line, on an interface that has its
// address by DHCP, took the live address away and passed. It is refused before anything is written.
func TestNetplanOverrideThatWouldTakeAnAddressAwayIsNotWritten(t *testing.T) {
	pre := netip.MustParsePrefix
	h, _ := ParseHostFile(sampleHostFile)
	k := newInstallKit(t)
	env, _, _ := k.env(t, goodFacts())
	run := &fakeRun{}
	env.Run = run
	env.Sleep = func(time.Duration) {}
	live := []NetAddr{{Prefix: pre("169.254.7.7/16")}, {Prefix: pre("10.0.0.77/24"), Global: true}}
	env.Net = func(context.Context) (NetState, error) {
		return NetState{Ifaces: []NetIface{{Name: "eth1", Addrs: live}}}, nil
	}
	s := &installRun{env: env}
	err := s.applyNetplan(context.Background(), h)
	if err == nil || !strings.Contains(err.Error(), "eth1 holds 10.0.0.77/24") {
		t.Fatalf("error %v, want the address that would be lost", err)
	}
	if _, stat := os.Stat(env.Paths.Netplan); !os.IsNotExist(stat) || run.count("netplan apply") != 0 {
		t.Errorf("the override was written (%v) or applied %d times", stat, run.count("netplan apply"))
	}
	// A link-local address is not one anybody is reached by.
	live = []NetAddr{{Prefix: pre("169.254.7.7/16")}, {Prefix: pre("10.0.0.2/24"), Global: true}}
	if err := s.applyNetplan(context.Background(), h); err != nil {
		t.Fatal(err)
	}
}

// An address the override itself gave is changed by changing its line and running `install` again: the old one is then neither refused
// nor waited for.
func TestNetplanOverrideChangesAnAddressItGave(t *testing.T) {
	pre := netip.MustParsePrefix
	h, _ := ParseHostFile(sampleHostFile)
	k := newInstallKit(t)
	env, _, _ := k.env(t, goodFacts())
	run := &fakeRun{}
	env.Run = run
	env.Sleep = func(time.Duration) {}
	old, changed := pre("10.0.0.2/24"), pre("10.0.0.3/24")
	after := 1 // the apply from which the interface holds the new address
	env.Net = func(context.Context) (NetState, error) {
		a := old
		if run.count("netplan apply") > after {
			a = changed
		}
		return NetState{Ifaces: []NetIface{{Name: "eth1", Addrs: []NetAddr{{Prefix: a, Global: true}}}}}, nil
	}
	s := &installRun{env: env}
	if err := s.applyNetplan(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	h.Static4[0].Addrs = []netip.Prefix{changed}
	if err := s.applyNetplan(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(env.Paths.Netplan); !strings.Contains(string(b), "- 10.0.0.3/24\n") || run.count("netplan apply") != 2 {
		t.Errorf("the new address was not applied (%d applies):\n%s", run.count("netplan apply"), b)
	}
}

// The way back is said to have brought the network back only when it was seen to.
func TestNetplanOverrideSaysWhenTheWayBackDidNotBringTheNetworkBack(t *testing.T) {
	pre := netip.MustParsePrefix
	whole := NetState{Ifaces: []NetIface{{Name: "eth0", Addrs: []NetAddr{{Prefix: pre("203.0.113.10/24"), Global: true}}}}}
	for _, c := range []struct {
		name      string
		failApply int // netplan applies that fail, from the first
		want      string
	}{
		{"the network stays away", 0, "did not come back"},
		{"both applies fail", 2, "failed on the state before it"},
		{"the override is refused and the way back stands", 1, "is as it was before it"},
	} {
		h, _ := ParseHostFile(sampleHostFile)
		k := newInstallKit(t)
		env, _, _ := k.env(t, goodFacts())
		run := &fakeRun{netplanFails: c.failApply}
		env.Run = run
		env.Sleep = func(time.Duration) {}
		env.Net = func(context.Context) (NetState, error) {
			if run.count("netplan apply") == 0 || c.failApply == 1 {
				return whole, nil
			}
			return NetState{}, nil
		}
		err := (&installRun{env: env}).applyNetplan(context.Background(), h)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want %q", c.name, err, c.want)
		}
		if c.failApply != 1 && strings.Contains(err.Error(), "is as it was") {
			t.Errorf("%s: %v claims the network is back", c.name, err)
		}
	}
}

// netplan can take a file and the host still drop off the network. The override is then taken away again by the run itself, since nobody
// may be able to log in to do it.
func TestNetplanOverrideThatCutsTheHostOffIsTakenAwayAgain(t *testing.T) {
	ip := func(s string) netip.Addr { return netip.MustParseAddr(s) }
	pre := func(s string) netip.Prefix { return netip.MustParsePrefix(s) }
	whole := NetState{
		Ifaces: []NetIface{
			{Name: "eth0", Addrs: []NetAddr{{Prefix: pre("203.0.113.10/24"), Global: true}}},
			{Name: "eth1", Addrs: []NetAddr{{Prefix: pre("10.0.0.2/24"), Global: true}}},
		},
		Routes4: []NetRoute{{Default: true, Via: ip("203.0.113.1"), Dev: "eth0"}},
		Routes6: []NetRoute{{Default: true, Via: ip("fe80::1"), Dev: "eth0", Protocol: "ra"}},
	}
	without := func(mut func(*NetState)) NetState {
		n := NetState{Ifaces: slices.Clone(whole.Ifaces), Routes4: whole.Routes4, Routes6: whole.Routes6}
		mut(&n)
		return n
	}
	noAddr := without(func(n *NetState) { n.Ifaces[0].Addrs = nil })
	noRoute := without(func(n *NetState) { n.Routes4 = nil })
	noStatic := without(func(n *NetState) { n.Ifaces[1].Addrs = nil })
	noRA := without(func(n *NetState) { n.Routes6 = nil })
	forever := func(first []NetState, rest NetState) func(int) NetState {
		return func(i int) NetState {
			if i < len(first) {
				return first[i]
			}
			return rest
		}
	}
	for _, c := range []struct {
		name string
		// after is what the network looks like at read i after the apply.
		after func(i int) NetState
		lost  string // "" is a network that stands
	}{
		{"stands", forever(nil, whole), ""},
		{"back after a lease", forever([]NetState{noAddr, noAddr, noRoute}, whole), ""},
		{"the address goes a moment later", forever([]NetState{whole, whole}, noAddr), "the address 203.0.113.10/24 of eth0"},
		{"no default route", forever(nil, noRoute), "the default route of eth0"},
		{"the other interface", forever(nil, noStatic), "the address 10.0.0.2/24 of eth1"},
		{"an advertisement not heard yet", forever(nil, noRA), ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, _ := ParseHostFile(sampleHostFile)
			k := newInstallKit(t)
			env, _, _ := k.env(t, goodFacts())
			run := &fakeRun{}
			env.Run = run
			env.Sleep = func(time.Duration) {}
			reads := 0
			env.Net = func(context.Context) (NetState, error) {
				if run.count("netplan apply") == 0 {
					return whole, nil
				}
				reads++
				return c.after(reads - 1), nil
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			err := (&installRun{env: env}).applyNetplan(ctx, h)
			_, stat := os.Stat(env.Paths.Netplan)
			marker := appliedMarker(filepath.Join(env.Paths.HostTool.StateDir, netplanAppliedFile))
			if c.lost == "" {
				if err != nil || stat != nil || marker == "" || run.count("netplan apply") != 1 {
					t.Fatalf("a network that stands: %v, file %v, marker %q, %d applies", err, stat, marker, run.count("netplan apply"))
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "then lost "+c.lost) {
				t.Fatalf("error %v, want the loss of %s", err, c.lost)
			}
			if !os.IsNotExist(stat) || marker != "" || run.count("netplan apply") != 2 {
				t.Fatalf("the override was not taken away: file %v, marker %q, %d applies", stat, marker, run.count("netplan apply"))
			}
		})
	}
	// The live network is what is held, not the lines of the file: an uplink4 line with an old address and gateway does not turn the
	// look at the uplink off. What the host does not hold is not asked for after.
	h, _ := ParseHostFile(sampleHostFile)
	h.Uplink4.Addr, h.Uplink4.Gateway = pre("198.51.100.9/24"), ip("198.51.100.1")
	if has := reachedBy(h, noStatic); has["the address 10.0.0.2/24 of eth1"] || !has["the address 203.0.113.10/24 of eth0"] ||
		!has["the default route of eth0 through 203.0.113.1"] {
		t.Errorf("reached by %v", has)
	}
	h.Uplink4 = nil
	if has := reachedBy(h, whole); !has["the IPv6 default route of eth0"] {
		t.Errorf("a host with no IPv4 uplink is reached by its IPv6 route: %v", has)
	}
}
