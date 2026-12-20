package release

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/schemacompat"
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
	reg := pinDebs(t, debs)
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
		Debs: debs, Sources: reg, Bundles: bundles, Notices: write("THIRD_PARTY_NOTICES", "notices"),
		Info:     ReleaseInfo{Release: "2026.12.1", MinFrom: "2026.11.0", Secrets: []string{"acme_key"}, KeyDomains: []string{}, MinFreeGiB: 10},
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
		"host/units/ctrlz-firewall.path", "host/units/docker.service.d/ctrlz-firewall.conf", "scripts/gen-secrets.sh", "scripts/host-backup.sh", "scripts/host-rehearsal.sh",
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
		"a docker package that is not the pinned file": func(t *testing.T, f *panelFixture) {
			makeDeb(t, filepath.Join(f.o.Debs, "docker-ce_1_amd64.deb"), "docker-ce", "1", ".gz", map[string]string{"./x": "another build"})
		},
		"two versions of one package": func(t *testing.T, f *panelFixture) {
			makeDeb(t, filepath.Join(f.o.Debs, "chrony_2_amd64.deb"), "chrony", "2", ".gz", map[string]string{"./x": "y"})
		},
		"a package for another architecture": func(t *testing.T, f *panelFixture) {
			makeDebArch(t, filepath.Join(f.o.Debs, "chrony_1_amd64.deb"), "chrony", "1", "arm64", ".gz", map[string]string{"./x": "y"})
		},
		"a pinned input with no pin yet": func(t *testing.T, f *panelFixture) {
			f.o.Sources.Inputs[0].SHA256, f.o.Sources.Inputs[0].Size = "", 0
		},
		"a docker package the registry does not pin": func(t *testing.T, f *panelFixture) {
			f.o.Sources.Inputs = f.o.Sources.Inputs[1:]
		},
		"no registry": func(t *testing.T, f *panelFixture) { f.o.Sources = nil },
		"an archive of an older release left in images/": func(t *testing.T, f *panelFixture) {
			plan, _ := ImagePlan(realCompose(t))
			old := imagesFor(t, plan, "2026.11.1", "")
			b, err := os.ReadFile(filepath.Join(old, "ctrlz_postgres.tar"))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(f.o.Images, "ctrlz_postgres_old.tar"), b, 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"a second archive of one image": func(t *testing.T, f *panelFixture) {
			b, err := os.ReadFile(filepath.Join(f.o.Images, "ctrlz_postgres.tar"))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(f.o.Images, "copy.tar"), b, 0o644); err != nil {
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

// pinDebs writes a registry that pins the four Docker packages of dir the way sources.yaml would after a pin.
func pinDebs(t *testing.T, dir string) *Sources {
	t.Helper()
	reg := &Sources{}
	for i, pkg := range PinnedDebs() {
		size, sum, err := hashFile(filepath.Join(dir, pkg+"_1_amd64.deb"))
		if err != nil {
			t.Fatal(err)
		}
		reg.Inputs = append(reg.Inputs, Source{
			Name: fmt.Sprintf("pkg%d", i), Kind: KindFile, URL: "https://example.test/" + pkg, Licence: "Apache-2.0",
			Announced: "2026-12-01", Size: size, SHA256: sum, Feeds: FeedsPanelDebs,
		})
	}
	if err := reg.Validate(); err != nil {
		t.Fatal(err)
	}
	return reg
}

// A release must never carry a file that the running stack or the maintainer's machine wrote into the working
// tree: git ignores them, so no review of the commit would show them, and the owner signs a list of paths.
func TestBuildPanelRefusesRuntimeStateAndSecrets(t *testing.T) {
	planted := []string{
		"deploy/chrony/nts/leaf.key", "deploy/chrony/nts/leaf.pem", "deploy/chrony/nts-mark/.chrony-started",
		"deploy/bundles/node-1.ctrlz", "deploy/compose/.env", "deploy/compose/.env.production",
		"deploy/compose/e2e-out/otp.txt", "deploy/compose/secrets/db_password", "content/en/tech/secrets/x",
	}
	for _, rel := range planted {
		t.Run(rel, func(t *testing.T) {
			f := newPanelFixture(t)
			f.o.Repo = copyRepoParts(t, f.o.Repo)
			full := filepath.Join(f.o.Repo, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte("PRIVATE"), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := BuildPanel(f.o)
			if err == nil || !strings.Contains(err.Error(), rel) || strings.Contains(err.Error(), "PRIVATE") {
				t.Fatalf("err = %v", err)
			}
			if exists(f.o.Out) || exists(UnsignedPath(f.o.Out)) {
				t.Error("a refused build left output")
			}
		})
	}
	// What git does track in those places is not state: the placeholders and the example file go in.
	f := newPanelFixture(t)
	f.o.Repo = copyRepoParts(t, f.o.Repo)
	for _, rel := range []string{"deploy/chrony/nts/.gitignore", "deploy/bundles/README.md"} {
		if _, err := os.Stat(filepath.Join(f.o.Repo, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("the repository no longer has %s: %v", rel, err)
		}
	}
	if err := os.WriteFile(filepath.Join(f.o.Repo, "deploy", "compose", ".env.example"), []byte("A=1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildPanel(f.o); err != nil {
		t.Fatalf("a clean tree with the tracked placeholders: %v", err)
	}
}

// copyRepoParts copies the parts of the repository that build panel reads into a new directory, so a test can
// plant a file in a tree of its own.
func copyRepoParts(t *testing.T, repo string) string {
	t.Helper()
	dst := t.TempDir()
	for _, d := range []string{"deploy", "migrations/postgres/bootstrap", "internal/ratelimit/lua", "content/fa/tech", "content/en/tech", "scripts"} {
		src := filepath.Join(repo, filepath.FromSlash(d))
		err := filepath.WalkDir(src, func(p string, e os.DirEntry, werr error) error {
			if werr != nil || e.IsDir() {
				return werr
			}
			rel, _ := filepath.Rel(repo, p)
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			out := filepath.Join(dst, rel)
			if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
				return err
			}
			return os.WriteFile(out, b, 0o644)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// The release code is read from the names of the numbered migrations (migrationCode), so the copy carries them as
	// empty files: the build reads no content of them, and a copy without them is a tree that has no code.
	names, err := filepath.Glob(filepath.Join(repo, "migrations", "postgres", "[0-9]*_*.sql"))
	if err != nil || len(names) == 0 {
		t.Fatalf("the repository holds no numbered migration: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(dst, "migrations", "postgres"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dst, "migrations", "postgres", filepath.Base(n)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

// release.json has arrays where the maintainer's file left them out: a nil slice would be written as null.
func TestBuildPanelWritesEmptyListsNotNull(t *testing.T) {
	f := newPanelFixture(t)
	f.o.Info.Secrets, f.o.Info.KeyDomains = nil, nil
	if _, err := BuildPanel(f.o); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(f.o.Out, "release.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "null") || !strings.Contains(string(raw), "\"secrets\": []") || !strings.Contains(string(raw), "\"key_domains\": []") {
		t.Errorf("release.json: %s", raw)
	}
}

// linkInPlace replaces the file with a link to a copy of itself outside the directory: every check reads the same
// bytes through it, which is how a link retargeted after the checks would look.
func linkInPlace(t *testing.T, path string) {
	t.Helper()
	target := filepath.Join(t.TempDir(), "target")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
}

// A link in debs/ or images/ is followed by every check and by a copy alike, so it is refused at the copy, and a
// refused build leaves no output.
func TestBuildPanelRefusesLinkedPackagesAndArchives(t *testing.T) {
	for name, pick := range map[string]func(f *panelFixture) string{
		"a pinned package": func(f *panelFixture) string { return filepath.Join(f.o.Debs, "docker-ce_1_amd64.deb") },
		"an image archive": func(f *panelFixture) string {
			ms, _ := filepath.Glob(filepath.Join(f.o.Images, "*.tar"))
			return ms[0]
		},
	} {
		f := newPanelFixture(t)
		linkInPlace(t, pick(f))
		if _, err := BuildPanel(f.o); err == nil {
			t.Errorf("%s: a link was built into the release", name)
		}
		if _, err := os.Lstat(f.o.Out); err == nil {
			t.Errorf("%s: the output was left", name)
		}
		if _, err := os.Lstat(UnsignedPath(f.o.Out)); err == nil {
			t.Errorf("%s: the unsigned manifest was left", name)
		}
	}
}

// What BuildDir copied must be what the checks read: a package whose copy differs from the sum taken at the check,
// or an image archive of the copy that no longer carries its tag, stops the release.
func TestHoldCopyToChecks(t *testing.T) {
	f := newPanelFixture(t)
	m, err := BuildPanel(f.o)
	if err != nil {
		t.Fatal(err)
	}
	compose := realCompose(t)
	plan, _ := ImagePlan(compose)
	relYML, err := RenderReleaseYML(plan, f.o.Info.Release)
	if err != nil {
		t.Fatal(err)
	}
	sums := map[string]string{}
	var archives []string
	for _, e := range m.Files {
		if strings.HasPrefix(e.Path, "debs/") {
			sums[e.Path] = fmt.Sprintf("%x", e.Sha256)
		}
		if strings.HasPrefix(e.Path, "images/") {
			archives = append(archives, strings.TrimPrefix(e.Path, "images/"))
		}
	}
	if err := holdCopyToChecks(f.o.Out, m, sums, compose, relYML, archives); err != nil {
		t.Fatalf("the honest copy: %v", err)
	}
	bad := map[string]string{}
	for k, v := range sums {
		bad[k] = v
	}
	bad["debs/docker-ce_1_amd64.deb"] = strings.Repeat("0", 64)
	if err := holdCopyToChecks(f.o.Out, m, bad, compose, relYML, archives); err == nil {
		t.Error("a package that differs from its checked sum passed")
	}
	short := map[string]string{}
	for k, v := range sums {
		short[k] = v
	}
	delete(short, "debs/docker-ce_1_amd64.deb")
	if err := holdCopyToChecks(f.o.Out, m, short, compose, relYML, archives); err == nil {
		t.Error("a package that was not checked passed")
	}
	if err := holdCopyToChecks(f.o.Out, m, sums, compose, relYML, archives[1:]); err == nil {
		t.Error("an archive that S5 did not accept passed")
	}
	// An archive of the copy replaced by one that carries no tag.
	img := filepath.Join(f.o.Out, "images", archives[0])
	if err := os.WriteFile(img, tarOf(t, map[string]string{"x": "y"}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := holdCopyToChecks(f.o.Out, m, sums, compose, relYML, archives); err == nil {
		t.Error("an archive replaced after S5 passed")
	}
}

// P7A6-r2-2 and r2-5: release.json code is a number the build computes from the migrations of the tree (the function that
// gives migrate.Code()), a maintainer's file may leave it out or repeat it, and any other value refuses the build.
func TestReleaseJSONCodeIsTheHighestMigrationOfTheTree(t *testing.T) {
	want, err := schemacompat.CodeOf(os.DirFS(filepath.Join("..", "..", "migrations", "postgres")))
	if err != nil || want < 1 {
		t.Fatalf("code of the tree: %d, %v", want, err)
	}
	read := func(f *panelFixture) ReleaseInfo {
		raw, err := os.ReadFile(filepath.Join(f.o.Out, "release.json"))
		if err != nil {
			t.Fatal(err)
		}
		var ri ReleaseInfo
		if err := json.Unmarshal(raw, &ri); err != nil {
			t.Fatal(err)
		}
		return ri
	}
	for _, stated := range []int64{0, want} {
		f := newPanelFixture(t)
		f.o.Info.Code = stated
		if _, err := BuildPanel(f.o); err != nil {
			t.Fatalf("code %d stated: %v", stated, err)
		}
		if got := read(f).Code; got != want {
			t.Errorf("code %d stated: release.json says %d, want %d", stated, got, want)
		}
	}
	for _, stated := range []int64{want - 1, want + 1, 9} {
		f := newPanelFixture(t)
		f.o.Info.Code = stated
		if _, err := BuildPanel(f.o); err == nil || !strings.Contains(err.Error(), "states code") {
			t.Errorf("code %d stated against %d: %v", stated, want, err)
		}
		if _, err := os.Stat(f.o.Out); err == nil {
			t.Errorf("a refused build left output for code %d", stated)
		}
	}
}

// A code written as text ("9" next to 140 sorts above it as a string) does not decode: the field is a number.
func TestReleaseInfoCodeIsANumberInTheFile(t *testing.T) {
	dir := t.TempDir()
	for body, ok := range map[string]bool{
		`{"release":"2026.12.1","min_free_gib":10,"code":140}`:   true,
		`{"release":"2026.12.1","min_free_gib":10}`:              true,
		`{"release":"2026.12.1","min_free_gib":10,"code":"abc"}`: false,
		`{"release":"2026.12.1","min_free_gib":10,"code":"9"}`:   false,
	} {
		p := filepath.Join(dir, "r.json")
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadReleaseInfo(p); (err == nil) != ok {
			t.Errorf("%s: err %v, want ok=%v", body, err, ok)
		}
	}
}

// TestEveryHostScriptTheCodeNamesIsShipped is R3-1: restore/rehearsalrig.go ran `sh /opt/ctrlz/current/scripts/host-rehearsal.sh` while the release
// did not carry that file, so every rehearsal verb and the nightly cleanup failed on a real server. Every non-test Go file that names a
// scripts/host-*.sh must name one that hostScripts ships, and every host-*.sh of scripts/ must be shipped too.
func TestEveryHostScriptTheCodeNamesIsShipped(t *testing.T) {
	shipped := map[string]bool{}
	for _, s := range hostScripts() {
		shipped[s] = true
	}
	named := regexp.MustCompile(`scripts/(host-[a-z-]+\.sh)`)
	root := filepath.Join("..", "..")
	found := 0
	err := filepath.WalkDir(filepath.Join(root, "internal"), func(p string, e os.DirEntry, werr error) error {
		if werr != nil || e.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return werr
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, m := range named.FindAllSubmatch(b, -1) {
			found++
			if !shipped[string(m[1])] {
				t.Errorf("%s names scripts/%s, which hostScripts does not ship", p, m[1])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if found == 0 {
		t.Fatal("the walk found no script name: the test looks at the wrong directory")
	}
	on, err := filepath.Glob(filepath.Join(root, "scripts", "host-*.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range on {
		if !shipped[filepath.Base(f)] {
			t.Errorf("%s is a host script that the release does not ship", f)
		}
	}
}
