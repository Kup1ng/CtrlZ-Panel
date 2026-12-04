package release

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

// panelFixture is a complete set of inputs for BuildPanel: the real repository tree for deploy/ and the rest, and
// fixture units, packages, archives and signed bundles.
type panelFixture struct {
	k *kit
	o PanelInputs
}

func newPanelFixture(t *testing.T) *panelFixture {
	t.Helper()
	k := newKit(t)
	repo, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	c := realCompose(t)
	plan, _ := ImagePlan(c)
	units := t.TempDir()
	for _, u := range RequiredUnits() {
		full := filepath.Join(units, filepath.FromSlash(u))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("[Unit]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	debs := t.TempDir()
	for _, p := range RequiredDebs() {
		makeDeb(t, filepath.Join(debs, p+"_1_amd64.deb"), p, "1", ".gz", map[string]string{"./x": "y"})
	}
	bundles := t.TempDir()
	for _, kind := range PanelKinds() {
		dir := buildKind(t, kind, map[string]string{"f": "data of " + kind.String()})
		signer := []int{0, 1}
		if kind == signv1.Kind_KIND_DNSROOT || kind == signv1.Kind_KIND_GEOIP || kind == signv1.Kind_KIND_SERVICES || kind == signv1.Kind_KIND_FILTERS {
			signer = []int{3}
		}
		if kind == signv1.Kind_KIND_DNSROOT {
			dir = buildKind(t, kind, map[string]string{"root.zone": "."})
		}
		k.sign(t, dir, signer...)
		o := PackOptions{Dir: dir, RootPath: k.rootPath, Now: testNow.Unix()}
		o.Out = filepath.Join(bundles, "tmp.ctrlz")
		p, err := Pack(o)
		if err != nil {
			t.Fatal(err)
		}
		name := fmt.Sprintf("%s-%d.ctrlz", strings.ToLower(strings.TrimPrefix(kind.String(), "KIND_")), p.Manifest.Version)
		if err := os.Rename(o.Out, filepath.Join(bundles, name)); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, content string) string {
		p := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	return &panelFixture{k: k, o: PanelInputs{
		Repo: repo, Units: units, HostTool: write("ctrlz-host", "elf"), Images: imagesFor(t, plan, "2026.12.1", ""),
		Debs: debs, Bundles: bundles, Notices: write("THIRD_PARTY_NOTICES", "notices"),
		Info:     ReleaseInfo{Release: "2026.12.1", MinFrom: "2026.11.0", Code: "abc", Secrets: []string{"acme_key"}, KeyDomains: []string{}, MinFreeGiB: 10},
		RootPath: k.rootPath, Out: filepath.Join(t.TempDir(), "panel"), Now: testNow.Unix(),
	}}
}

func TestBuildPanelTree(t *testing.T) {
	f := newPanelFixture(t)
	m, err := BuildPanel(f.o)
	if err != nil {
		t.Fatal(err)
	}
	if m.Kind != signv1.Kind_KIND_PANEL || m.Tag != "2026.12.1" || m.ExpiresAt-m.CreatedAt != 365*86400 {
		t.Fatalf("manifest header %+v", m)
	}
	have := map[string]bool{}
	for _, e := range m.Files {
		have[e.Path] = true
		if strings.HasSuffix(e.Path, ".go") || strings.HasPrefix(e.Path, "deploy/docker/") || strings.HasPrefix(e.Path, "deploy/host/test/") {
			t.Errorf("a development file is in the release: %s", e.Path)
		}
	}
	for _, p := range []string{"release.json", "release.yml", "host/ctrlz", "THIRD_PARTY_NOTICES", "deploy/compose/docker-compose.yml",
		"host/units/ctrlz-firewall.path", "host/units/docker.service.d/ctrlz-firewall.conf", "scripts/gen-secrets.sh",
		"internal/ratelimit/lua/take.lua", "migrations/postgres/bootstrap/repair.sh", "debs/docker-ce_1_amd64.deb"} {
		if !have[p] {
			t.Errorf("%s is not in the tree", p)
		}
	}
	for _, kind := range PanelKinds() {
		n := 0
		for p := range have {
			if strings.HasPrefix(p, "bundles/"+strings.ToLower(strings.TrimPrefix(kind.String(), "KIND_"))+"-") {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%v: %d bundle files", kind, n)
		}
	}
	// release.json carries what the tree says: the release, and the node bundle's version.
	raw, err := os.ReadFile(filepath.Join(f.o.Out, "release.json"))
	if err != nil {
		t.Fatal(err)
	}
	var ri ReleaseInfo
	if err := json.Unmarshal(raw, &ri); err != nil {
		t.Fatal(err)
	}
	if ri.Release != "2026.12.1" || ri.NodeVersion != 202612041200 || ri.MinFrom != "2026.11.0" || ri.MinFreeGiB != 10 {
		t.Errorf("release.json %+v", ri)
	}
	// Signed by the root keys and packed, it reads back as a panel bundle.
	f.k.sign(t, f.o.Out, 0, 1)
	o := packOpts(f.k, f.o.Out)
	if _, err := Pack(o); err != nil {
		t.Fatalf("pack: %v", err)
	}
	if got, err := ReadBundleFile(o.Out, mustRoot(t, f.k), signv1.Kind_KIND_PANEL, testNow.Unix()); err != nil || len(got.Files) != len(m.Files) {
		t.Fatalf("read back: %v", err)
	}
}

func TestBuildPanelRefusals(t *testing.T) {
	cases := map[string]func(t *testing.T, f *panelFixture){
		"a unit of P6 missing": func(t *testing.T, f *panelFixture) {
			if err := os.Remove(filepath.Join(f.o.Units, "ctrlz-cert-apply.timer")); err != nil {
				t.Fatal(err)
			}
		},
		"the drop-in of the firewall missing": func(t *testing.T, f *panelFixture) {
			if err := os.RemoveAll(filepath.Join(f.o.Units, "docker.service.d")); err != nil {
				t.Fatal(err)
			}
		},
		"a package of the install missing": func(t *testing.T, f *panelFixture) {
			if err := os.Remove(filepath.Join(f.o.Debs, "nftables_1_amd64.deb")); err != nil {
				t.Fatal(err)
			}
		},
		"a bundle kind missing": func(t *testing.T, f *panelFixture) {
			ms, _ := filepath.Glob(filepath.Join(f.o.Bundles, "xray-*.ctrlz"))
			if err := os.Remove(ms[0]); err != nil {
				t.Fatal(err)
			}
		},
		"a bundle renamed to another version": func(t *testing.T, f *panelFixture) {
			ms, _ := filepath.Glob(filepath.Join(f.o.Bundles, "node-*.ctrlz"))
			if err := os.Rename(ms[0], filepath.Join(f.o.Bundles, "node-1.ctrlz")); err != nil {
				t.Fatal(err)
			}
		},
		"a damaged bundle": func(t *testing.T, f *panelFixture) {
			ms, _ := filepath.Glob(filepath.Join(f.o.Bundles, "geoip-*.ctrlz"))
			b, _ := os.ReadFile(ms[0])
			b[len(b)-1500] ^= 1
			if err := os.WriteFile(ms[0], b, 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"a second bundle of one kind": func(t *testing.T, f *panelFixture) {
			ms, _ := filepath.Glob(filepath.Join(f.o.Bundles, "services-*.ctrlz"))
			b, _ := os.ReadFile(ms[0])
			// A newer name for the same bytes does not match its own manifest, so the duplicate is also refused by the name rule.
			if err := os.WriteFile(filepath.Join(f.o.Bundles, "services-1.ctrlz"), b, 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"a bundle of a kind the panel file does not carry": func(t *testing.T, f *panelFixture) {
			src := t.TempDir()
			if err := os.MkdirAll(filepath.Join(src, "debs"), 0o755); err != nil {
				t.Fatal(err)
			}
			makeDeb(t, filepath.Join(src, "debs", "openssl_1_amd64.deb"), "openssl", "1", ".gz", map[string]string{"./x": "y"})
			in, _ := CollectDir(src)
			out := filepath.Join(t.TempDir(), "b")
			now := testNow.Unix()
			if _, err := BuildDir(out, Params{Kind: signv1.Kind_KIND_OS_DEBS, Version: 202612041200, MinVersion: 1, CreatedAt: now, ExpiresAt: ExpiryFor(signv1.Kind_KIND_OS_DEBS, now)}, in); err != nil {
				t.Fatal(err)
			}
			f.k.sign(t, out, 0, 1)
			if _, err := Pack(PackOptions{Dir: out, RootPath: f.k.rootPath, Now: now, Out: filepath.Join(f.o.Bundles, "os_debs-202612041200.ctrlz")}); err != nil {
				t.Fatal(err)
			}
		},
		"an image archive missing": func(t *testing.T, f *panelFixture) {
			if err := os.Remove(filepath.Join(f.o.Images, "ctrlz_postgres.tar")); err != nil {
				t.Fatal(err)
			}
		},
		"no free space figure":   func(t *testing.T, f *panelFixture) { f.o.Info.MinFreeGiB = 0 },
		"an unusable version":    func(t *testing.T, f *panelFixture) { f.o.Info.Release = "a b" },
		"a root that is no root": func(t *testing.T, f *panelFixture) { f.o.RootPath = f.o.Notices },
		"bundles from another root": func(t *testing.T, f *panelFixture) {
			f.o.RootPath = newKit(t).rootPath
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			f := newPanelFixture(t)
			mut(t, f)
			if _, err := BuildPanel(f.o); err == nil {
				t.Fatal("built")
			}
			if exists(f.o.Out) || exists(UnsignedPath(f.o.Out)) {
				t.Error("a refused build left output")
			}
		})
	}
}
