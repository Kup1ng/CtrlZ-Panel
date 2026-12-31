package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/offline"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
)

const (
	licURL  = "https://lic.example.org/LICENSE"
	listURL = "https://a.example.org/a.txt"
	svcURL  = "https://c.example.org/services.txt"
)

var (
	// The grant and the last words of the MIT licence, the licence the fixture registry declares.
	licText = []byte("Permission is hereby granted, free of charge, to any person. NO OTHER DEALINGS IN THE SOFTWARE.\n")
	listTxt = []byte("# Last modified: 25 Nov 2026 07:34 UTC\nexample.com\nexample.net\n")
)

func hexSum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func src(id string, class source.Class, url string) string {
	return fmt.Sprintf("  - id: %s\n    class: %s\n    urls: [%s]\n    format: domains\n    licence: MIT\n    licence_url: %s\n    licence_sha256: %s\n    notice: \"n\"\n    expect: {min: 1, max: 1000}\n    max_bytes: 4096\n    match: suffix\n    announced: \"2026-12-01\"\n",
		id, class, url, licURL, hexSum(licText))
}

type getterFunc func(context.Context, fetch.Request, io.Writer) (fetch.Response, error)

func (f getterFunc) Get(ctx context.Context, r fetch.Request, w io.Writer) (fetch.Response, error) {
	return f(ctx, r, w)
}

// fixtureDeps is a registry with announced sources, served by a fake, so the command runs the way it does on the build machine with no network.
func fixtureDeps(t *testing.T) deps {
	t.Helper()
	reg, err := source.Parse([]byte("version: 1\ndefs: {}\nsources:\n" + src("one/a", source.ClassFilters, listURL) + src("bootmortis", source.ClassServices, svcURL) + "modes: {}\n"))
	if err != nil {
		t.Fatal(err)
	}
	bodies := map[string][]byte{licURL: licText, listURL: listTxt, svcURL: []byte("svc.example\n")}
	return deps{
		inActions: func() bool { return true },
		registry:  func() (*source.Registry, error) { return reg, nil },
		getter: func(*source.Registry) (fetch.Getter, error) {
			return getterFunc(func(_ context.Context, r fetch.Request, w io.Writer) (fetch.Response, error) {
				b, ok := bodies[r.URL]
				if !ok {
					return fetch.Response{}, &fetch.Error{Code: fetch.CodeRefused, Status: 404}
				}
				_, err := w.Write(b)
				return fetch.Response{Status: 200, Headers: map[string]string{}}, err
			}), nil
		},
	}
}

func doWith(t *testing.T, d deps, args ...string) (int, string, string) {
	t.Helper()
	var out, errw bytes.Buffer
	code := runWith(args, &out, &errw, now, d)
	return code, out.String(), errw.String()
}

// writeBase writes a base that passes the panel's judgement with its floors on (S11: 100,000 never-proxied rows, 100 protected, 50
// infrastructure ones).
func writeBase(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	lines := func(n int, f string) []byte {
		var b bytes.Buffer
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, f+"\n", i)
		}
		return b.Bytes()
	}
	const services = `[{"slug":"google","wire_id":1,"category":"tools","name_en":"Google","name_fa":"گوگل","name_fa_reviewed":true,"source":"v2fly","license":"MIT",
  "geosite":["google"],"aliases":["google"],"single_reviewed":true,
  "domains":[{"pattern":"google.com","kind":"domain","source":"v2fly","license":"MIT","checked":{"state":"alive","date":"2026-11-20"}}]},
 {"slug":"digikala","wire_id":4,"category":"shop","name_en":"Digikala","name_fa":"دیجی‌کالا","source":"own","license":"MIT","iranian":true,"single_reviewed":true,
  "domains":[{"pattern":"digikala.com","kind":"domain","source":"own","license":"MIT","checked":{"state":"alive","date":"2026-11-20"}}]}]`
	for name, data := range map[string][]byte{
		base.FileServices:       []byte(services),
		base.FileLosses:         []byte("# slug reason\n"),
		base.FileNoRedirect:     lines(100_050, "domain nr%d.example-ir.com"),
		base.FileNoRedirectDeny: []byte("sanctions.example\n"),
		base.FileProtected:      lines(120, "p%d.example.ir"),
		base.FileSentinels:      []byte("sentinels:\n  - host: google.com\n    services: [google]\n"),
		base.FileDenylist:       lines(60, "cdn%d.example.net"),
		base.FileParents:        []byte("google.com\n"),
		base.FileRewrites:       []byte(`[{"kind":"safe_search","name":"www.google.com","target":"forcesafesearch.google.com"},{"kind":"youtube","name":"www.youtube.com","target":"restrict.youtube.com"}]`),
		base.FileCommon:         []byte("apple.com\n"),
		base.FileGovernment:     []byte("gov.example\n"),
		base.FileClickbait:      []byte("clickbait.example\n"),
		base.FileDrugs:          []byte("drugs.example\n"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// signKit is a test root whose catalog role holds a panel key (index 3) and an offline key (index 4).
type signKit struct {
	priv []ed25519.PrivateKey
	root string
}

func newSignKit(t *testing.T) *signKit {
	t.Helper()
	k := &signKit{}
	var pub []*signv1.PublicKey
	for i := 0; i < 5; i++ {
		p, pr, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub = append(pub, &signv1.PublicKey{KeyId: manifest.KeyID(p), Ed25519: p})
		k.priv = append(k.priv, pr)
	}
	const far = int64(1) << 40
	root := &signv1.Root{Version: 1, ExpiresAt: far, Keys: pub, Threshold: 2, RootKeyIds: [][]byte{pub[0].KeyId, pub[1].KeyId},
		Roles: []*signv1.RoleGrant{
			{Role: signv1.Role_ROLE_BUNDLE, KeyIds: [][]byte{pub[0].KeyId, pub[1].KeyId}, Threshold: 2, ExpiresAt: far},
			{Role: signv1.Role_ROLE_POLICY, KeyIds: [][]byte{pub[2].KeyId}, Threshold: 1, ExpiresAt: far},
			{Role: signv1.Role_ROLE_CATALOG, KeyIds: [][]byte{pub[3].KeyId, pub[4].KeyId}, Threshold: 1, ExpiresAt: far},
		}}
	raw, err := protojson.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	k.root = filepath.Join(t.TempDir(), "root.json")
	if err := os.WriteFile(k.root, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return k
}

// sign is the offline signing step: the unsigned envelope next to the directory, signed by one key, written as dir/manifest.json.
func (k *signKit) sign(t *testing.T, dir string, key int) {
	t.Helper()
	raw, err := os.ReadFile(release.UnsignedPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	env := &signv1.Envelope{}
	if err := protojson.Unmarshal(raw, env); err != nil {
		t.Fatal(err)
	}
	pub := k.priv[key].Public().(ed25519.PublicKey)
	env.Signatures = append(env.Signatures, &signv1.Signature{KeyId: manifest.KeyID(pub), Sig: ed25519.Sign(k.priv[key], manifest.SigningInput(env.PayloadType, env.Payload))})
	out, err := protojson.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, release.ManifestFile), out, 0o644); err != nil {
		t.Fatal(err)
	}
}

// unpack reads a .ctrlz file as the panel's inbox does (manifest.ReadArchive against the root) into a new directory.
func unpack(t *testing.T, k *signKit, file string, kind signv1.Kind) string {
	t.Helper()
	rawRoot, err := os.ReadFile(k.root)
	if err != nil {
		t.Fatal(err)
	}
	root := &signv1.Root{}
	if err := protojson.Unmarshal(rawRoot, root); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	dst := t.TempDir()
	open := func(p string, _ uint64) (io.WriteCloser, error) {
		full := filepath.Join(dst, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return nil, err
		}
		return os.Create(full)
	}
	if _, err := manifest.ReadArchive(f, root, kind, now.Unix(), func(signv1.Kind) uint64 { return 0 }, open); err != nil {
		t.Fatalf("the archive does not read back: %v", err)
	}
	return dst
}

// The whole build-machine path of one bundle with a test key: fetch, build, sign (the offline step), pack, and the panel's reader of the
// archive returns the directory the importer reads. A filters and a services bundle both go through it.
func TestADataBundleGoesFromFetchToTheDirectoryTheImporterReads(t *testing.T) {
	d := fixtureDeps(t)
	reg, _ := d.registry()
	k := newSignKit(t)
	for _, c := range []struct {
		class string
		kind  signv1.Kind
		args  []string
	}{
		{"filters", signv1.Kind_KIND_FILTERS, nil},
		{"services", signv1.Kind_KIND_SERVICES, []string{"--base", writeBase(t)}},
	} {
		t.Run(c.class, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "fetched")
			code, out, e := doWith(t, d, append([]string{"catalog", "fetch", "--class", c.class, "--out", dir}, c.args...)...)
			if code != 0 || !strings.Contains(out, "\tok\t1\n") || !strings.Contains(out, c.class+": 1 sources, 0 not ok") {
				t.Fatalf("fetch: %d %q %q", code, out, e)
			}
			if code, _, e := doWith(t, d, "catalog", "check", "--class", c.class, "--dir", dir); code != 0 {
				t.Fatalf("check: %d %q", code, e)
			}
			bundle := filepath.Join(t.TempDir(), "bundle")
			if code, _, e := doWith(t, d, "build", "dir", "--kind", c.class, "--from", dir, "--out", bundle); code != 0 {
				t.Fatalf("build dir: %d %q", code, e)
			}
			k.sign(t, bundle, 4)
			file := filepath.Join(t.TempDir(), c.class+".ctrlz")
			if code, _, e := doWith(t, d, "pack", "--dir", bundle, "--root", k.root, "--out", file); code != 0 {
				t.Fatalf("pack: %d %q", code, e)
			}
			got := unpack(t, k, file, c.kind)
			if _, err := fetcher.ReadManifest(os.DirFS(got), reg, source.Class(c.class)); err != nil {
				t.Fatalf("the importer's reader refuses the unpacked bundle: %v", err)
			}
			chk := offline.Check{Class: source.Class(c.class), Registry: reg, Now: func() time.Time { return now }}
			if _, err := offline.Directory(os.DirFS(got), chk); err != nil {
				t.Fatalf("the unpacked bundle fails the check: %v", err)
			}
			if c.class == "services" {
				if files, err := base.ReadFS(os.DirFS(filepath.Join(got, "base"))); err != nil || len(files) != len(base.Names()) {
					t.Fatalf("base in the bundle: %d files, %v", len(files), err)
				}
			}
		})
	}
}

// build dir never signs a directory that the check would refuse: a changed byte, a stray file, or a directory made by hand.
func TestBuildDirRefusesADataDirectoryThatFailsTheCheck(t *testing.T) {
	d := fixtureDeps(t)
	dir := filepath.Join(t.TempDir(), "fetched")
	if code, _, e := doWith(t, d, "catalog", "fetch", "--class", "filters", "--out", dir); code != 0 {
		t.Fatal(e)
	}
	build := func() (int, string, string) {
		out := filepath.Join(t.TempDir(), "bundle")
		code, o, e := doWith(t, d, "build", "dir", "--kind", "filters", "--from", dir, "--out", out)
		if _, err := os.Stat(out); code != 0 && err == nil {
			t.Error("a refused build left a bundle directory")
		}
		if _, err := os.Stat(release.UnsignedPath(out)); code != 0 && err == nil {
			t.Error("a refused build left an unsigned manifest")
		}
		return code, o, e
	}
	if code, _, e := build(); code != 0 {
		t.Fatalf("the unedited directory: %q", e)
	}
	var gzb bytes.Buffer
	zw := gzip.NewWriter(&gzb)
	_, _ = zw.Write([]byte("evil.example\n"))
	_ = zw.Close()
	if err := os.WriteFile(filepath.Join(dir, "one~a", "0.gz"), gzb.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, e := build(); code == 0 || !strings.Contains(e, "one/a") {
		t.Fatalf("an edited data file was bundled: %d %q", code, e)
	}
}

// The three data kinds have no generic path: a directory handed to `build dir` for them is judged, and the kinds that have their own checks
// are as they were.
func TestBuildDirJudgesTheThreeDataKindsAndOnlyThem(t *testing.T) {
	d := fixtureDeps(t)
	from := t.TempDir()
	if err := os.WriteFile(filepath.Join(from, "root.zone"), []byte("."), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"filters", "services", "geoip"} {
		out := filepath.Join(t.TempDir(), "b")
		if code, _, e := doWith(t, d, "build", "dir", "--kind", kind, "--from", from, "--out", out); code == 0 {
			t.Errorf("%s: a directory with no sources.json was bundled (%q)", kind, e)
		}
	}
	out := filepath.Join(t.TempDir(), "b")
	if code, _, e := doWith(t, d, "build", "dir", "--kind", "xray", "--from", from, "--out", out); code != 0 {
		t.Errorf("xray: %d %q", code, e)
	}
}

func TestCatalogUsage(t *testing.T) {
	d := fixtureDeps(t)
	for _, args := range [][]string{
		{"catalog"}, {"catalog", "nope"}, {"catalog", "fetch"}, {"catalog", "fetch", "--class", "dnsroot", "--out", "x"},
		{"catalog", "check", "--class", "filters"}, {"catalog", "fetch", "--class", "filters", "--out", filepath.Join(t.TempDir(), "x"), "--bogus"},
	} {
		if code, _, _ := doWith(t, d, args...); code != 1 {
			t.Errorf("%v: code %d, want 1", args, code)
		}
	}
	// With nothing announced the real binary asks for nothing and makes no bundle: the shipped registry with nothing announced.
	out := filepath.Join(t.TempDir(), "x")
	// (The registry is the file, and is not whatever the build's Load answers: a lab build's Load announces the fixture sources.)
	embedded := deps{registry: func() (*source.Registry, error) { return unannouncedRegistry(t), nil }, getter: realGetter}
	if code, _, e := doWith(t, embedded, "catalog", "fetch", "--class", "filters", "--out", out); code != 1 || !strings.Contains(e, "nothing is announced") {
		t.Errorf("embedded registry: %d %q", code, e)
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("a run with nothing announced left a directory")
	}
}
