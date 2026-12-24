package release

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

// The fixture is a small root zone signed with a test key (tag 53568), made once with the test zone maker of
// shared/rootzone, valid from 2026-01-01 to 2090 (a 32-bit signature time reads only 68 years ahead of now).
func dnsrootOpts(t *testing.T) DNSRootOptions {
	t.Helper()
	anchors, err := os.ReadFile(filepath.Join("testdata", "root.ds"))
	if err != nil {
		t.Fatal(err)
	}
	return DNSRootOptions{
		Zone: filepath.Join("testdata", "root.zone"), Anchors: anchors, RequireTag: 53568,
		Out: filepath.Join(t.TempDir(), "dnsroot"), Now: testNow.Unix(),
	}
}

func TestBuildDNSRootThenPack(t *testing.T) {
	o := dnsrootOpts(t)
	m, res, err := BuildDNSRoot(o)
	if err != nil {
		t.Fatal(err)
	}
	if m.Kind != signv1.Kind_KIND_DNSROOT || len(m.Files) != 1 || m.Files[0].Path != "root.zone" ||
		m.Tag != "2026120100" || res.Serial != 2026120100 || m.MinVersion != m.Version ||
		m.ExpiresAt-m.CreatedAt != 90*86400 || m.Version != 202612041200 {
		t.Fatalf("manifest %+v", m)
	}
	k := newKit(t)
	k.sign(t, o.Out, 3) // the catalog key signs a data kind
	p, err := Pack(packOpts(k, o.Out))
	if err != nil || p.Manifest.Version != m.Version {
		t.Fatalf("pack: %v", err)
	}
}

func TestBuildDNSRootRefusesWhatDoesNotProve(t *testing.T) {
	zone, err := os.ReadFile(filepath.Join("testdata", "root.zone"))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(t *testing.T, o *DNSRootOptions){
		"the real key tag is required by default": func(t *testing.T, o *DNSRootOptions) { o.RequireTag = 0 },
		"another key's anchor": func(t *testing.T, o *DNSRootOptions) {
			o.Anchors = []byte(strings.Replace(string(o.Anchors), "00167D32", "00167D33", 1))
		},
		"a record added to the zone": func(t *testing.T, o *DNSRootOptions) {
			p := filepath.Join(t.TempDir(), "root.zone")
			if err := os.WriteFile(p, append(zone, []byte(".\t86400\tIN\tTXT\t\"x\"\n")...), 0o644); err != nil {
				t.Fatal(err)
			}
			o.Zone = p
		},
		"before the signatures begin": func(t *testing.T, o *DNSRootOptions) {
			o.Now = time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC).Unix()
		},
		"no zone":    func(t *testing.T, o *DNSRootOptions) { o.Zone = filepath.Join(t.TempDir(), "none") },
		"no anchors": func(t *testing.T, o *DNSRootOptions) { o.Anchors = nil },
	}
	for name, mut := range cases {
		o := dnsrootOpts(t)
		mut(t, &o)
		if _, _, err := BuildDNSRoot(o); err == nil {
			t.Errorf("%s: built", name)
		}
		if exists(o.Out) || exists(UnsignedPath(o.Out)) {
			t.Errorf("%s: left output", name)
		}
	}
}

func TestBuildDNSRootRisesAboveTheHighest(t *testing.T) {
	o := dnsrootOpts(t)
	o.Highest = 300000000000
	m, _, err := BuildDNSRoot(o)
	if err != nil || m.Version != 300000000001 {
		t.Fatalf("%v %v", m, err)
	}
}

func TestBuildDNSRootRefusesAForgedRootDS(t *testing.T) {
	forged := ". IN DS 38696 8 2 " + strings.Repeat("AB", 32) + "\n"
	_, _, err := BuildDNSRoot(DNSRootOptions{
		Zone: filepath.Join("testdata", "root.zone"), Anchors: []byte(forged),
		Out: filepath.Join(t.TempDir(), "out"), Now: testNow.Unix(),
	})
	if err == nil || !strings.Contains(err.Error(), "root KSK") {
		t.Fatalf("err = %v", err)
	}
}

// One anchor of the real key does not make a list trustworthy: rootzone.Check trusts every anchor it is given, so
// a zone signed by a second, foreign anchor must not be proven (and nothing is written).
func TestBuildDNSRootRefusesAnExtraAnchor(t *testing.T) {
	ds, _ := testRootAnchors(t)
	out := filepath.Join(t.TempDir(), "out")
	_, _, err := BuildDNSRoot(DNSRootOptions{
		Zone: filepath.Join("testdata", "root.zone"), Anchors: []byte(ds38696 + ds),
		Out: out, Now: testNow.Unix(),
	})
	if err == nil || !strings.Contains(err.Error(), "root KSK") {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Lstat(out); err == nil {
		t.Error("an output directory was written")
	}
}
