package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/rootzone"
)

const (
	ds38696 = ". IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16\n"
	ds20326 = ". IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D\n"
)

func compress(t *testing.T, ext string, raw []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	var w io.WriteCloser
	switch ext {
	case "", ".bz2": // bz2 is never decoded here; the member name is what the test needs
		return raw
	case ".gz":
		w = gzip.NewWriter(&b)
	case ".xz":
		xw, err := xz.NewWriter(&b)
		if err != nil {
			t.Fatal(err)
		}
		w = xw
	case ".zst":
		zw, err := zstd.NewWriter(&b)
		if err != nil {
			t.Fatal(err)
		}
		w = zw
	default:
		t.Fatalf("compression %q", ext)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func tarOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for n, c := range files {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(c)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(c)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// makeDeb writes a .deb with the control fields and data files, both tars compressed as ext.
func makeDeb(t *testing.T, path, pkg, ver, ext string, data map[string]string) {
	t.Helper()
	makeDebArch(t, path, pkg, ver, "amd64", ext, data)
}

func makeDebArch(t *testing.T, path, pkg, ver, arch, ext string, data map[string]string) {
	t.Helper()
	makeDebTar(t, path, pkg, ver, arch, ext, tarOf(t, data))
}

// makeDebTar is makeDebArch with the data tar given as bytes, for a test that needs an entry of another type.
func makeDebTar(t *testing.T, path, pkg, ver, arch, ext string, dataTar []byte) {
	t.Helper()
	control := fmt.Sprintf("Package: %s\nVersion: %s\nArchitecture: %s\nDescription: x\n long line\n", pkg, ver, arch)
	var b bytes.Buffer
	b.WriteString(arMagic)
	member := func(name string, body []byte) {
		fmt.Fprintf(&b, "%-16s%-12s%-6s%-6s%-8s%-10d`\n", name, "0", "0", "0", "100644", len(body))
		b.Write(body)
		if len(body)%2 == 1 {
			b.WriteByte('\n')
		}
	}
	member("debian-binary", []byte("2.0\n"))
	member("control.tar"+ext, compress(t, ext, tarOf(t, map[string]string{"./control": control})))
	member("data.tar"+ext, compress(t, ext, dataTar))
	if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func debsDir(t *testing.T, debs map[string]map[string]string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "debs")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for pkg, data := range debs {
		makeDeb(t, filepath.Join(dir, pkg+"_1_amd64.deb"), pkg, "1", ".gz", data)
	}
	return filepath.Dir(dir)
}

func TestReadDebInEveryCompression(t *testing.T) {
	for _, ext := range []string{"", ".gz", ".xz", ".zst"} {
		p := filepath.Join(t.TempDir(), "a.deb")
		makeDeb(t, p, "dns-root-data", "2024071801", ext, map[string]string{"./usr/share/dns/root.ds": ds38696})
		d, err := ReadDeb(p)
		if err != nil || d.Package != "dns-root-data" || d.Version != "2024071801" || d.Architecture != "amd64" {
			t.Errorf("%q: %+v %v", ext, d, err)
		}
		if err := CheckRootData(p); err != nil {
			t.Errorf("%q: %v", ext, err)
		}
	}
	p := filepath.Join(t.TempDir(), "a.deb")
	makeDeb(t, p, "x", "1", ".bz2", map[string]string{"a": "b"})
	if _, err := ReadDeb(p); err == nil {
		t.Error("an unsupported compression was read")
	}
}

func TestReadDebRefusesDamage(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"empty":     "",
		"not ar":    "hello, this is not a package",
		"no member": arMagic,
		"bad hdr":   arMagic + strings.Repeat("x", 60),
		"truncated": arMagic + fmt.Sprintf("%-16s%-12s%-6s%-6s%-8s%-10d`\n", "control.tar", "0", "0", "0", "100644", 5000) + "abc",
	} {
		p := filepath.Join(dir, name+".deb")
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadDeb(p); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

// The root KSK rolled to tag 38696 on 2026-10-11: a dns-root-data that lacks it does not ship (8.1).
func TestCheckRootDataNeedsTheCurrentKey(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]struct {
		root string
		ok   bool
	}{
		"current and old": {ds38696 + ds20326, true},
		"current":         {ds38696, true},
		"only the old":    {ds20326, false},
		"not anchors":     {"nonsense\n", false},
		"empty":           {"", false},
	}
	for name, c := range cases {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".deb")
		makeDeb(t, p, "dns-root-data", "1", ".gz", map[string]string{"./usr/share/dns/root.ds": c.root})
		if err := CheckRootData(p); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	p := filepath.Join(dir, "nofile.deb")
	makeDeb(t, p, "dns-root-data", "1", ".gz", map[string]string{"./usr/share/other": "x"})
	if err := CheckRootData(p); err == nil {
		t.Error("a package with no root.ds passed")
	}
}

func TestCheckDebsByKind(t *testing.T) {
	root := map[string]string{"./usr/share/dns/root.ds": ds38696}
	stale := map[string]string{"./usr/share/dns/root.ds": ds20326}
	other := map[string]string{"./x": "y"}
	cases := []struct {
		name string
		kind signv1.Kind
		debs map[string]map[string]string
		ok   bool
	}{
		{"unbound set", signv1.Kind_KIND_UNBOUND, map[string]map[string]string{"unbound": other, "libunbound8": other, "dns-root-data": root}, true},
		{"unbound set without libunbound8", signv1.Kind_KIND_UNBOUND, map[string]map[string]string{"unbound": other, "dns-root-data": root}, false},
		{"unbound set with a stale root", signv1.Kind_KIND_UNBOUND, map[string]map[string]string{"unbound": other, "libunbound8": other, "dns-root-data": stale}, false},
		{"os set", signv1.Kind_KIND_OS_DEBS, map[string]map[string]string{"openssl": other, "libc6": other}, true},
		{"os set with unbound", signv1.Kind_KIND_OS_DEBS, map[string]map[string]string{"openssl": other, "unbound": other}, false},
		{"os set with libunbound8", signv1.Kind_KIND_OS_DEBS, map[string]map[string]string{"libunbound8": other}, false},
		{"os set with dns-root-data", signv1.Kind_KIND_OS_DEBS, map[string]map[string]string{"dns-root-data": root}, false},
		{"empty os set", signv1.Kind_KIND_OS_DEBS, map[string]map[string]string{}, false},
		{"node with a stale root", signv1.Kind_KIND_NODE, map[string]map[string]string{"dns-root-data": stale, "chrony": other}, false},
		{"node with a good root", signv1.Kind_KIND_NODE, map[string]map[string]string{"dns-root-data": root, "chrony": other}, true},
	}
	for _, c := range cases {
		list, err := CheckDebs(c.kind, debsDir(t, c.debs))
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
		if err == nil && len(list) != len(c.debs) {
			t.Errorf("%s: package list %v", c.name, list)
		}
	}
}

// Pack runs the package checks of the kinds that carry packages, so a bundle that was built by another
// tool and signed still does not pack with a stale root key.
func TestPackChecksThePackages(t *testing.T) {
	k := newKit(t)
	build := func(ds string) string {
		src := t.TempDir()
		if err := os.MkdirAll(filepath.Join(src, "debs"), 0o755); err != nil {
			t.Fatal(err)
		}
		makeDeb(t, filepath.Join(src, "debs", "dns-root-data_1_all.deb"), "dns-root-data", "1", ".gz", map[string]string{"./usr/share/dns/root.ds": ds})
		in, err := CollectDir(src)
		if err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(t.TempDir(), "b")
		now := testNow.Unix()
		if _, err := BuildDir(out, Params{Kind: signv1.Kind_KIND_NODE, Version: 202612041200, MinVersion: 1, CreatedAt: now, ExpiresAt: ExpiryFor(signv1.Kind_KIND_NODE, now)}, in); err != nil {
			t.Fatal(err)
		}
		k.sign(t, out, 0, 1)
		return out
	}
	if _, err := Pack(packOpts(k, build(ds38696))); err != nil {
		t.Errorf("good root: %v", err)
	}
	if _, err := Pack(packOpts(k, build(ds20326))); err == nil {
		t.Error("a node bundle with a stale root key packed")
	}
}

// A key tag is 16 bits and names no key: a DS of tag 38696 whose digest is another key's is not the root KSK.
func TestRootDataNeedsTheRootKSKDigestNotJustTheTag(t *testing.T) {
	forged := strings.Replace(ds38696, "683D2D0A", "683D2D0B", 1)
	p := filepath.Join(t.TempDir(), "d.deb")
	makeDeb(t, p, "dns-root-data", "2024071801", ".gz", map[string]string{"./usr/share/dns/root.ds": forged})
	if err := CheckRootData(p); err == nil {
		t.Fatal("a forged DS of the right tag passed")
	}
	makeDeb(t, p, "dns-root-data", "2024071801", ".gz", map[string]string{"./usr/share/dns/root.ds": ds38696})
	if err := CheckRootData(p); err != nil {
		t.Fatalf("the real DS: %v", err)
	}
}

// testRootAnchors returns the DS file and the KSK line (DNSKEY) of the test root zone, tag 53568.
func testRootAnchors(t *testing.T) (ds, key string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "root.ds"))
	if err != nil {
		t.Fatal(err)
	}
	z, err := os.ReadFile(filepath.Join("testdata", "root.zone"))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(z), "\n") {
		if strings.Contains(l, "\tDNSKEY\t257 ") {
			return string(b), l + "\n"
		}
	}
	t.Fatal("no KSK in the test zone")
	return "", ""
}

// A DNSKEY anchor (root.key) is hashed to its DS digest the way RFC 4034 says: the test zone's own KSK must come
// out as the digest that testdata/root.ds, made by the zone maker, holds for it.
func TestAnchorDigestOfADNSKEYIsTheDS(t *testing.T) {
	ds, key := testRootAnchors(t)
	dsA, err := rootzone.ParseAnchors([]byte(ds))
	if err != nil {
		t.Fatal(err)
	}
	keyA, err := rootzone.ParseAnchors([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	want, _ := anchorDigest(dsA[0])
	got, ok := anchorDigest(keyA[0])
	if !ok || got != want || keyA[0].Tag != dsA[0].Tag {
		t.Fatalf("DNSKEY digest %s (tag %d), DS %s (tag %d)", got, keyA[0].Tag, want, dsA[0].Tag)
	}
}

// With a trust list of its own (a test key cannot have the real digest) the checks accept the DS and the DNSKEY
// of that key, and nothing beside them.
func TestCheckRootAnchorsEveryAnchorMustBeTrusted(t *testing.T) {
	ds, key := testRootAnchors(t)
	a, err := rootzone.ParseAnchors([]byte(ds + key))
	if err != nil {
		t.Fatal(err)
	}
	d, _ := anchorDigest(a[0])
	trust := []rootTrust{{a[0].Tag, a[0].Algorithm, d}}
	// RootKeyTag is required by the check, so the test key must stand in for it: retag the list.
	for i := range a {
		a[i].Tag = RootKeyTag
	}
	trust[0].Tag = RootKeyTag
	if err := checkRootAnchors(a, trust); err != nil {
		t.Fatalf("the trusted DS and DNSKEY: %v", err)
	}
	extra := append(append([]rootzone.Anchor{}, a...), rootzone.Anchor{Tag: 1, Algorithm: 8, DigestType: 2, Digest: bytes.Repeat([]byte{7}, 32)})
	if err := checkRootAnchors(extra, trust); err == nil {
		t.Error("an extra DS next to the trusted one passed")
	}
	key2 := append([]rootzone.Anchor{}, a...)
	key2[1].PublicKey = append([]byte{9}, key2[1].PublicKey...)
	if err := checkRootAnchors(key2, trust); err == nil {
		t.Error("an extra key next to the trusted one passed")
	}
	if err := checkRootAnchors(a[:0], trust); err == nil {
		t.Error("no anchor passed")
	}
}

// The real key plus another is a file in which a zone signed by the other key proves: it does not pass, in root.ds
// or in root.key, which Unbound trusts and nothing used to read.
func TestRootDataRefusesAnExtraOrForeignAnchor(t *testing.T) {
	ds, key := testRootAnchors(t)
	dir := t.TempDir()
	cases := []struct {
		name string
		data map[string]string
		ok   bool
	}{
		{"real DS", map[string]string{"./usr/share/dns/root.ds": ds38696}, true},
		{"real and previous DS", map[string]string{"./usr/share/dns/root.ds": ds38696 + ds20326}, true},
		{"extra DS in root.ds", map[string]string{"./usr/share/dns/root.ds": ds38696 + ds}, false},
		{"foreign DNSKEY in root.key", map[string]string{"./usr/share/dns/root.ds": ds38696, "./usr/share/dns/root.key": key}, false},
		{"unreadable root.key", map[string]string{"./usr/share/dns/root.ds": ds38696, "./usr/share/dns/root.key": "garbage\n"}, false},
	}
	for _, c := range cases {
		p := filepath.Join(dir, strings.ReplaceAll(c.name, " ", "_")+".deb")
		makeDeb(t, p, "dns-root-data", "1", ".gz", c.data)
		if err := CheckRootData(p); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// A root.key that is a link points Unbound at a file this check did not read.
func TestRootDataRefusesALinkedRootKey(t *testing.T) {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	_ = tw.WriteHeader(&tar.Header{Name: "./usr/share/dns/root.ds", Mode: 0o644, Size: int64(len(ds38696)), Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte(ds38696))
	_ = tw.WriteHeader(&tar.Header{Name: "./usr/share/dns/root.key", Linkname: "/etc/elsewhere", Typeflag: tar.TypeSymlink})
	_ = tw.Close()
	p := filepath.Join(t.TempDir(), "d.deb")
	makeDebTar(t, p, "dns-root-data", "1", "amd64", ".gz", b.Bytes())
	if err := CheckRootData(p); err == nil {
		t.Fatal("a linked root.key passed")
	}
}
