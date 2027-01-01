package release

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// There is no lab-tagged test file here on purpose: the planner of CI refuses one in the root module. The tests judge both
// behaviours through the allowLab parameter, and the one test that goes through BuildPanel expects what this build does
// (builderIsLab), so it is right in a release build and in a lab build alike.

func jsonOf(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// savedArchive is a `docker save` of the classic layout: manifest.json names the config entry, which carries the labels.
func savedArchive(t *testing.T, tag string, labels map[string]string) []byte {
	t.Helper()
	cfg := map[string]any{"architecture": "amd64", "config": map[string]any{"Labels": labels}}
	list := []map[string]any{{"Config": "abc123.json", "RepoTags": []string{tag}, "Layers": []string{"x/layer.tar"}}}
	return tarOf(t, map[string]string{
		"manifest.json": jsonOf(t, list), "abc123.json": jsonOf(t, cfg), "x/layer.tar": strings.Repeat("L", 3000),
	})
}

// ociArchive is the layout of a containerd image store: index.json -> an image index -> an image manifest -> a config.
func ociArchive(t *testing.T, tag string, labels map[string]string, extra map[string]string) []byte {
	t.Helper()
	cfg := jsonOf(t, map[string]any{"config": map[string]any{"Labels": labels}})
	man := jsonOf(t, map[string]any{"config": map[string]string{"digest": "sha256:c0"}, "layers": []any{}})
	inner := jsonOf(t, map[string]any{"manifests": []map[string]string{{"digest": "sha256:m0"}, {"digest": "sha256:other-platform"}}})
	idx := jsonOf(t, map[string]any{"manifests": []map[string]any{{"digest": "sha256:i0", "annotations": map[string]string{"io.containerd.image.name": "docker.io/" + tag}}}})
	files := map[string]string{"index.json": idx, "blobs/sha256/i0": inner, "blobs/sha256/m0": man, "blobs/sha256/c0": cfg, "blobs/sha256/l0": strings.Repeat("G", 3000)}
	for k, v := range extra {
		if v == "" {
			delete(files, k)
		} else {
			files[k] = v
		}
	}
	return tarOf(t, files)
}

func writeTar(t *testing.T, raw []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "img.tar")
	if err := os.WriteFile(p, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLabLabelIsFoundInEveryLayout(t *testing.T) {
	lab := map[string]string{labImageLabel: "1"}
	for name, tc := range map[string]struct {
		raw  []byte
		want bool
	}{
		"classic with the label":      {savedArchive(t, "ctrlz/panel:1", lab), true},
		"classic with another label":  {savedArchive(t, "ctrlz/panel:1", map[string]string{"org.opencontainers.image.title": "x"}), false},
		"classic with no labels":      {savedArchive(t, "ctrlz/panel:1", nil), false},
		"a label of value 0 is a lab": {savedArchive(t, "ctrlz/panel:1", map[string]string{labImageLabel: "0"}), true},
		"an empty value is a lab":     {savedArchive(t, "ctrlz/panel:1", map[string]string{labImageLabel: ""}), true},
		"oci with the label":          {ociArchive(t, "ctrlz/panel:1", lab, nil), true},
		"oci with no label":           {ociArchive(t, "ctrlz/panel:1", nil, nil), false},
		"classic container_config": {tarOf(t, map[string]string{
			"manifest.json": `[{"Config":"c.json","RepoTags":["ctrlz/panel:1"]}]`,
			"c.json":        `{"config":{},"container_config":{"Labels":{"org.ctrlz.lab":"1"}}}`}), true},
		"the label only in a layer body is not a label": {tarOf(t, map[string]string{
			"manifest.json": `[{"Config":"c.json","RepoTags":["ctrlz/panel:1"]}]`,
			"c.json":        `{"config":{"Labels":{}}}`,
			"l/layer.tar":   `org.ctrlz.lab=1 {"config":{"Labels":{"org.ctrlz.lab":"1"}}}`}), false},
	} {
		got, err := archiveHoldsLabImage(writeTar(t, tc.raw))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got != tc.want {
			t.Errorf("%s: lab = %v, want %v", name, got, tc.want)
		}
	}
}

// The check cannot say that an archive holds no lab image when it cannot read the config, so it refuses.
func TestLabCheckFailsClosedOnAnArchiveItCannotRead(t *testing.T) {
	huge := `{"config":{"Labels":{"x":"` + strings.Repeat("a", labEntryMax) + `"}}}`
	for name, raw := range map[string][]byte{
		"no manifest and no index":    tarOf(t, map[string]string{"layer": "x"}),
		"a config that is not there":  tarOf(t, map[string]string{"manifest.json": `[{"Config":"gone.json","RepoTags":["a:1"]}]`}),
		"an image with no config":     tarOf(t, map[string]string{"manifest.json": `[{"RepoTags":["a:1"]}]`}),
		"a manifest.json that is bad": tarOf(t, map[string]string{"manifest.json": `[{`}),
		"a config that is bad":        tarOf(t, map[string]string{"manifest.json": `[{"Config":"c.json"}]`, "c.json": `{"config":`}),
		"oci without its config":      ociArchive(t, "a:1", nil, map[string]string{"blobs/sha256/c0": ""}),
		"oci with a digest of a path": ociArchive(t, "a:1", nil, map[string]string{"blobs/sha256/m0": `{"config":{"digest":"sha256:../../x"}}`}),
		"a config too large":          tarOf(t, map[string]string{"manifest.json": `[{"Config":"c.json"}]`, "c.json": huge}),
		"not a tar":                   []byte("this is not a tar archive at all, just text that fills more than a header block " + strings.Repeat("z", 600)),
	} {
		if lab, err := archiveHoldsLabImage(writeTar(t, raw)); err == nil {
			t.Errorf("%s: accepted (lab = %v)", name, lab)
		}
	}
}

func TestLabIndexNestingIsBounded(t *testing.T) {
	files := map[string]string{"index.json": `{"manifests":[{"digest":"sha256:n0"}]}`}
	for i := 0; i < labDepthMax+3; i++ {
		files["blobs/sha256/n"+string(rune('0'+i))] = `{"manifests":[{"digest":"sha256:n` + string(rune('0'+i+1)) + `"}]}`
	}
	_, err := archiveHoldsLabImage(writeTar(t, tarOf(t, files)))
	if err == nil || !strings.Contains(err.Error(), "nests too deep") {
		t.Errorf("an index nested deeper than the bound was followed: %v", err)
	}
}

func TestRefuseLabImages(t *testing.T) {
	dir := t.TempDir()
	put := func(name string, raw []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	put("a.tar", savedArchive(t, "ctrlz/a:1", nil))
	put("b.tar", savedArchive(t, "ctrlz/b:1", map[string]string{labImageLabel: "1"}))
	if err := refuseLabImages(dir, []string{"a.tar"}, false); err != nil {
		t.Fatalf("a real image: %v", err)
	}
	err := refuseLabImages(dir, []string{"a.tar", "b.tar"}, false)
	if err == nil || !strings.Contains(err.Error(), "b.tar") || !strings.Contains(err.Error(), "lab image") {
		t.Fatalf("a lab image among real ones: %v", err)
	}
	if err := refuseLabImages(dir, []string{"a.tar", "b.tar"}, true); err != nil {
		t.Fatalf("a lab builder refused a lab image: %v", err)
	}
	if err := refuseLabImages(dir, []string{"missing.tar"}, false); err == nil {
		t.Error("a missing archive was passed")
	}
}

// putLabArchive replaces the archive of the Panel image in a fixture's images directory with a lab one carrying the tag
// the plan wants.
func putLabArchive(t *testing.T, f *panelFixture, name string) {
	t.Helper()
	raw := savedArchive(t, "ctrlz/"+name+":"+f.o.Info.Release, map[string]string{labImageLabel: "1"})
	if err := os.WriteFile(filepath.Join(f.o.Images, "ctrlz_"+name+".tar"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

// A real image is what 9.2 builds; one lab image in the directory refuses the release of a release builder, and the lab
// builder takes it. Both the Panel image and a web placeholder count.
func TestBuildPanelRefusesALabImage(t *testing.T) {
	for _, name := range []string{"panel", "web-panel", "web-admin"} {
		f := newPanelFixture(t)
		putLabArchive(t, f, name)
		_, err := BuildPanel(f.o)
		if builderIsLab {
			if err != nil {
				t.Errorf("%s: a lab build of the builder refused a lab image: %v", name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), "lab image") {
			t.Errorf("%s: a release was built with a lab image: %v", name, err)
		}
		if _, e := os.Lstat(f.o.Out); e == nil {
			t.Errorf("%s: the output of the refused build was left", name)
		}
		if _, e := os.Lstat(UnsignedPath(f.o.Out)); e == nil {
			t.Errorf("%s: the unsigned manifest of the refused build was left", name)
		}
	}
}

// S5 as a command (`ctrlz-release images --release-yml`) holds the same rule, so a directory of archives cannot be passed
// there and then built elsewhere.
func TestCheckReleaseRefusesALabImage(t *testing.T) {
	c := realCompose(t)
	p, _ := ImagePlan(c)
	yml, _ := RenderReleaseYML(p, "7")
	dir := imagesFor(t, p, "7", "")
	if err := CheckRelease(c, yml, dir); err != nil {
		t.Fatalf("real images: %v", err)
	}
	raw := savedArchive(t, "ctrlz/panel:7", map[string]string{labImageLabel: "1"})
	if err := os.WriteFile(filepath.Join(dir, "ctrlz_panel.tar"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	err := CheckRelease(c, yml, dir)
	if builderIsLab {
		if err != nil {
			t.Fatalf("a lab build refused a lab image: %v", err)
		}
		return
	}
	if err == nil {
		t.Fatal("a lab image passed S5")
	}
}

// The copy is read again after BuildDir wrote it (holdCopyToChecks), so an archive swapped for a lab one in between is
// caught there too.
func TestHoldCopyToChecksRefusesALabImage(t *testing.T) {
	if builderIsLab {
		t.Skip("a lab build accepts lab images, so there is no refusal to show")
	}
	f := newPanelFixture(t)
	m, err := BuildPanel(f.o)
	if err != nil {
		t.Fatal(err)
	}
	compose := realCompose(t)
	plan, _ := ImagePlan(compose)
	relYML, _ := RenderReleaseYML(plan, f.o.Info.Release)
	var archives []string
	sums := map[string]string{} // as the honest copy test builds them, so the refusal is the lab one and not the package one
	for _, e := range m.Files {
		if strings.HasPrefix(e.Path, "debs/") {
			sums[e.Path] = fmt.Sprintf("%x", e.Sha256)
		}
		if strings.HasPrefix(e.Path, "images/") {
			archives = append(archives, strings.TrimPrefix(e.Path, "images/"))
		}
	}
	raw := savedArchive(t, "ctrlz/panel:"+f.o.Info.Release, map[string]string{labImageLabel: "1"})
	if err := os.WriteFile(filepath.Join(f.o.Out, "images", "ctrlz_panel.tar"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := holdCopyToChecks(f.o.Out, m, sums, compose, relYML, archives); err == nil || !strings.Contains(err.Error(), "lab image") {
		t.Errorf("a lab image swapped into the copy passed: %v", err)
	}
}
