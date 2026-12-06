package release

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

func packOpts(k *kit, dir string) PackOptions {
	return PackOptions{Dir: dir, RootPath: k.rootPath, Out: filepath.Join(filepath.Dir(dir), "x.ctrlz"), Now: testNow.Unix()}
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

// A directory that was built and signed packs into a file that the real reader accepts and that is the same
// bytes the second time.
func TestPackRoundTripAndDeterminism(t *testing.T) {
	k := newKit(t)
	dir := buildKind(t, signv1.Kind_KIND_XRAY, map[string]string{"bin/xray": "binary", "LICENSE": "MPL"})
	k.sign(t, dir, 0, 1)
	o := packOpts(k, dir)
	p, err := Pack(o)
	if err != nil {
		t.Fatal(err)
	}
	if p.Manifest.Kind != signv1.Kind_KIND_XRAY || len(p.Manifest.Files) != 2 || p.Size == 0 || len(p.SHA256) != 64 {
		t.Fatalf("result %+v", p)
	}
	m, err := ReadBundleFile(o.Out, mustRoot(t, k), signv1.Kind_KIND_XRAY, testNow.Unix())
	if err != nil || m.Version != p.Manifest.Version {
		t.Fatalf("the written file is not readable: %v", err)
	}
	o2 := o
	o2.Out = filepath.Join(filepath.Dir(dir), "y.ctrlz")
	p2, err := Pack(o2)
	if err != nil {
		t.Fatal(err)
	}
	if p2.SHA256 != p.SHA256 {
		t.Error("the same directory gave two different files")
	}
}

func mustRoot(t *testing.T, k *kit) *signv1.Root {
	t.Helper()
	r, err := readRoot(k.rootPath)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// Each way a file could reach a server that the signature does not cover is refused by Pack, and a refusal
// leaves no output and no part file behind.
func TestPackRefusals(t *testing.T) {
	cases := []struct {
		name    string
		kind    signv1.Kind
		signers []int
		mutate  func(t *testing.T, dir string, o *PackOptions)
		want    error // nil: any error
	}{
		{"one of two root keys", signv1.Kind_KIND_XRAY, []int{0}, nil, manifest.ErrThreshold},
		{"signed by the online catalog key", signv1.Kind_KIND_XRAY, []int{3}, nil, manifest.ErrThreshold},
		{"data kind signed by the root keys", signv1.Kind_KIND_GEOIP, []int{0, 1}, nil, manifest.ErrTooManySignatures},
		{"a file the manifest does not list", signv1.Kind_KIND_XRAY, []int{0, 1}, func(t *testing.T, dir string, _ *PackOptions) {
			if err := os.WriteFile(filepath.Join(dir, "extra"), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, nil},
		{"a file changed after the build, same size", signv1.Kind_KIND_XRAY, []int{0, 1}, func(t *testing.T, dir string, _ *PackOptions) {
			if err := os.WriteFile(filepath.Join(dir, "bin", "xray"), []byte("BINARY"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, manifest.ErrHashMismatch},
		{"a file changed after the build, other size", signv1.Kind_KIND_XRAY, []int{0, 1}, func(t *testing.T, dir string, _ *PackOptions) {
			if err := os.WriteFile(filepath.Join(dir, "bin", "xray"), []byte("longer binary"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, nil},
		{"a listed file removed", signv1.Kind_KIND_XRAY, []int{0, 1}, func(t *testing.T, dir string, _ *PackOptions) {
			if err := os.Remove(filepath.Join(dir, "bin", "xray")); err != nil {
				t.Fatal(err)
			}
		}, nil},
		{"a clock past the expiry", signv1.Kind_KIND_XRAY, []int{0, 1}, func(t *testing.T, _ string, o *PackOptions) {
			o.Now = testNow.Unix() + 400*86_400
		}, manifest.ErrManifestExpired},
		{"a clock a day and more behind the build", signv1.Kind_KIND_XRAY, []int{0, 1}, func(t *testing.T, _ string, o *PackOptions) {
			o.Now = testNow.Unix() - 3*86_400
		}, manifest.ErrFuture},
		{"a higher version already held", signv1.Kind_KIND_XRAY, []int{0, 1}, func(t *testing.T, _ string, o *PackOptions) {
			o.Highest = 999_999_999_999_999
		}, manifest.ErrRollback},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			k := newKit(t)
			dir := buildKind(t, c.kind, map[string]string{"bin/xray": "binary"})
			k.sign(t, dir, c.signers...)
			o := packOpts(k, dir)
			if c.mutate != nil {
				c.mutate(t, dir, &o)
			}
			_, err := Pack(o)
			if err == nil {
				t.Fatal("Pack accepted it")
			}
			if c.want != nil && !errors.Is(err, c.want) {
				t.Errorf("error %v, want %v", err, c.want)
			}
			if exists(o.Out) || exists(o.Out+".part") {
				t.Error("a refused pack left a file behind")
			}
		})
	}
}

// An output file that exists is never overwritten.
func TestPackKeepsAnExistingOutput(t *testing.T) {
	k := newKit(t)
	dir := buildKind(t, signv1.Kind_KIND_XRAY, map[string]string{"a": "1"})
	k.sign(t, dir, 0, 1)
	o := packOpts(k, dir)
	if err := os.WriteFile(o.Out, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Pack(o); err == nil {
		t.Fatal("Pack replaced an existing file")
	}
	if b, _ := os.ReadFile(o.Out); string(b) != "keep" {
		t.Error("the existing file was changed")
	}
}

// A catalog bundle packs when the catalog key signs it, which is the build outside the panel of 6.3.
func TestPackDataKindBySignerRole(t *testing.T) {
	k := newKit(t)
	dir := buildKind(t, signv1.Kind_KIND_SERVICES, map[string]string{"sources.json": "{}"})
	k.sign(t, dir, 3)
	if _, err := Pack(packOpts(k, dir)); err != nil {
		t.Fatal(err)
	}
}

// A dnsroot bundle holds root.zone and nothing else (CheckNodeFiles), because a node fetches what it lists.
func TestPackDNSRootHoldsOnlyTheZone(t *testing.T) {
	k := newKit(t)
	dir := buildKind(t, signv1.Kind_KIND_DNSROOT, map[string]string{"root.zone": ".", "other": "x"})
	k.sign(t, dir, 3)
	if _, err := Pack(packOpts(k, dir)); err == nil {
		t.Fatal("a dnsroot bundle with a second file packed")
	}
}

func TestBuildDirRefusals(t *testing.T) {
	src := writeTree(t, map[string]string{"a": "1"})
	in, _ := CollectDir(src)
	now := testNow.Unix()
	good := Params{Kind: signv1.Kind_KIND_XRAY, Version: 5, MinVersion: 5, CreatedAt: now, ExpiresAt: now + 10}
	bad := map[string]func(*Params){
		"certs reserved":      func(p *Params) { p.Kind = signv1.Kind_KIND_CERTS },
		"images reserved":     func(p *Params) { p.Kind = signv1.Kind_KIND_IMAGES },
		"no kind":             func(p *Params) { p.Kind = signv1.Kind_KIND_UNSPECIFIED },
		"min above version":   func(p *Params) { p.MinVersion = 6 },
		"no version":          func(p *Params) { p.Version = 0; p.MinVersion = 0 },
		"expires before":      func(p *Params) { p.ExpiresAt = p.CreatedAt },
		"tag too long":        func(p *Params) { p.Tag = string(make([]byte, 65)) },
		"no creation time":    func(p *Params) { p.CreatedAt = 0 },
		"an unrelated kind 0": func(p *Params) { p.Kind = 0 },
	}
	for name, mut := range bad {
		p := good
		mut(&p)
		out := filepath.Join(t.TempDir(), "o")
		if _, err := BuildDir(out, p, in); err == nil {
			t.Errorf("%s: built", name)
		}
		if exists(out) || exists(UnsignedPath(out)) {
			t.Errorf("%s: left output", name)
		}
	}
	// A path named manifest.json, in any case, would collide with entry 1 of the archive.
	for _, n := range []string{"manifest.json", "Manifest.JSON"} {
		out := filepath.Join(t.TempDir(), "o")
		if _, err := BuildDir(out, good, []Input{{Path: n, Src: in[0].Src}}); err == nil {
			t.Errorf("%s accepted", n)
		}
	}
	if _, err := BuildDir(filepath.Join(t.TempDir(), "o"), good, nil); err == nil {
		t.Error("no files accepted")
	}
	// An existing output directory is not reused.
	out := t.TempDir()
	if _, err := BuildDir(out, good, in); err == nil {
		t.Error("an existing directory was reused")
	}
}

// The manifest lists the bytes that are in the directory, sorted, and the unsigned file sits beside it.
func TestBuildDirManifestMatchesTheBytes(t *testing.T) {
	dir := buildKind(t, signv1.Kind_KIND_XRAY, map[string]string{"z": "last", "a/b": "first"})
	env, err := readEnvelope(UnsignedPath(dir))
	if err != nil || len(env.Signatures) != 0 {
		t.Fatalf("unsigned manifest: %v %v", err, env)
	}
	have, err := CollectDir(dir)
	if err != nil || len(have) != 2 || have[0].Path != "a/b" || have[1].Path != "z" {
		t.Fatalf("directory %v %v", have, err)
	}
}

func TestVersionAndExpiry(t *testing.T) {
	now := testNow.Unix()
	if v := NextVersion(now, 0); v != 202612041200 {
		t.Errorf("version %d", v)
	}
	if v := NextVersion(now, 202612041200); v != 202612041201 {
		t.Errorf("a version not above the highest: %d", v)
	}
	if v := NextVersion(now, 300000000000); v != 300000000001 {
		t.Errorf("a clock behind the highest: %d", v)
	}
	if got := ExpiryFor(signv1.Kind_KIND_GEOIP, now) - now; got != 90*86400 {
		t.Errorf("data kind expires after %d", got)
	}
	for _, k := range []signv1.Kind{signv1.Kind_KIND_NODE, signv1.Kind_KIND_PANEL, signv1.Kind_KIND_XRAY, signv1.Kind_KIND_UNBOUND, signv1.Kind_KIND_OS_DEBS} {
		if got := ExpiryFor(k, now) - now; got != 365*86400 {
			t.Errorf("%v expires after %d", k, got)
		}
	}
}

// The owner may keep the unsigned manifest of a bundle whose directory is gone. A second build to the same name must
// refuse, and must leave that file as it was.
func TestBuildDirKeepsAnUnsignedManifestItDidNotWrite(t *testing.T) {
	src := writeTree(t, map[string]string{"f": "x"})
	in, err := CollectDir(src)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "bundle")
	if err := os.WriteFile(UnsignedPath(out), []byte("the owner's file"), 0o644); err != nil {
		t.Fatal(err)
	}
	now := testNow.Unix()
	_, err = BuildDir(out, Params{Kind: signv1.Kind_KIND_GEOIP, Version: 202612041200, MinVersion: 1,
		CreatedAt: now, ExpiresAt: ExpiryFor(signv1.Kind_KIND_GEOIP, now)}, in)
	if err == nil {
		t.Fatal("built over an existing unsigned manifest")
	}
	if got, rerr := os.ReadFile(UnsignedPath(out)); rerr != nil || string(got) != "the owner's file" {
		t.Errorf("the earlier manifest is %q, %v", got, rerr)
	}
	if exists(out) {
		t.Error("a refused build made a directory")
	}
}
