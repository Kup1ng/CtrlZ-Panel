package release

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func realCompose(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "compose", "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// imagesFor writes one archive per image of the plan, each carrying its tag in the Docker save layout.
func imagesFor(t *testing.T, p *Plan, version string, skip string) string {
	t.Helper()
	dir := t.TempDir()
	for _, im := range p.Images {
		if im.Name == skip {
			continue
		}
		// A real docker save names the config of each image; the lab check (labimage.go) reads it.
		list, _ := json.Marshal([]map[string]any{{"Config": "cfg.json", "RepoTags": []string{im.Tag(version)}}})
		raw := tarOf(t, map[string]string{"manifest.json": string(list), "cfg.json": `{"config":{}}`, "blobs/layer": strings.Repeat("x", 2000)})
		if err := os.WriteFile(filepath.Join(dir, strings.ReplaceAll(im.Name, "/", "_")+".tar"), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestImagePlanOfTheRealComposeFile(t *testing.T) {
	c := realCompose(t)
	p, err := ImagePlan(c)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]ImageSpec{}
	for _, im := range p.Images {
		by[im.Name] = im
	}
	own := by["ctrlz/panel"]
	for _, svc := range []string{"api", "admin", "worker", "hub", "migrate"} {
		if p.ImageOf[svc] != "ctrlz/panel" {
			t.Errorf("%s runs %s", svc, p.ImageOf[svc])
		}
	}
	if own.Source != "" || by["ctrlz/web-panel"].Source != "" || by["ctrlz/web-admin"].Source != "" {
		t.Error("an image of this tree has a pull source")
	}
	for _, name := range []string{"ctrlz/postgres", "ctrlz/caddy", "ctrlz/valkey", "ctrlz/clickhouse-server", "ctrlz/busybox"} {
		if !pinnedRef.MatchString(by[name].Source) {
			t.Errorf("%s: source %q is not pinned", name, by[name].Source)
		}
	}
	if len(by["ctrlz/valkey"].Services) != 2 {
		t.Errorf("valkey services %v", by["ctrlz/valkey"].Services)
	}
}

func TestReleaseYMLCoversEveryServiceAndIsStable(t *testing.T) {
	c := realCompose(t)
	p, err := ImagePlan(c)
	if err != nil {
		t.Fatal(err)
	}
	y1, err := RenderReleaseYML(p, "1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	y2, _ := RenderReleaseYML(p, "1.2.3")
	if string(y1) != string(y2) {
		t.Error("two renders differ")
	}
	text := string(y1)
	for svc, name := range p.ImageOf {
		if !strings.Contains(text, "\n  "+svc+":\n    image: "+name+":1.2.3\n    pull_policy: never\n    build: !reset null\n") {
			t.Errorf("%s is not covered in the expected form", svc)
		}
	}
	if strings.Count(text, "CTRLZ_VERSION") != len(p.Images[indexOf(p, "ctrlz/panel")].Services) {
		t.Error("CTRLZ_VERSION is not set on exactly the services of the Go image")
	}
	if strings.Contains(text, "@sha256") {
		t.Error("a digest reference is in release.yml")
	}
	for _, bad := range []string{"", "-x", "a b", "a@b", "a:b", strings.Repeat("a", 65)} {
		if _, err := RenderReleaseYML(p, bad); err == nil {
			t.Errorf("version %q accepted", bad)
		}
	}
}

func indexOf(p *Plan, name string) int {
	for i, im := range p.Images {
		if im.Name == name {
			return i
		}
	}
	return -1
}

// S5: a release is complete only when every service is covered, nothing can be pulled and every tag is in an archive.
func TestCheckRelease(t *testing.T) {
	c := realCompose(t)
	p, _ := ImagePlan(c)
	good, _ := RenderReleaseYML(p, "7")
	imgs := imagesFor(t, p, "7", "")
	if err := CheckRelease(c, good, imgs); err != nil {
		t.Fatalf("a good release: %v", err)
	}
	edit := func(old, nw string) []byte {
		if !strings.Contains(string(good), old) {
			t.Fatalf("no %q in release.yml", old)
		}
		return []byte(strings.Replace(string(good), old, nw, 1))
	}
	cases := map[string][]byte{
		"a policy of always":           edit("pull_policy: never", "pull_policy: always"),
		"no policy":                    edit("    pull_policy: never\n", ""),
		"a build section kept":         edit("build: !reset null", "build: {context: .}"),
		"a build that is not reset":    edit("build: !reset null", "build: null"),
		"a digest reference":           edit("image: ctrlz/postgres:7", "image: mydb:18.7@sha256:"+strings.Repeat("a", 64)),
		"a registry name":              edit("image: ctrlz/postgres:7", "image: docker.io/ctrlz/postgres:7"),
		"another image for a service":  edit("image: ctrlz/postgres:7", "image: ctrlz/caddy:7"),
		"another version on a service": edit("image: ctrlz/postgres:7", "image: ctrlz/postgres:8"),
		"a service missing":            []byte(strings.Replace(string(good), "\n  postgres:\n    image: ctrlz/postgres:7\n    pull_policy: never\n    build: !reset null", "", 1)),
		"a service added":              append(append([]byte{}, good...), []byte("  extra:\n    image: ctrlz/extra:7\n    pull_policy: never\n    build: !reset null\n")...),
	}
	for name, y := range cases {
		if err := CheckRelease(c, y, imgs); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := CheckRelease(c, good, imagesFor(t, p, "7", "ctrlz/postgres")); err == nil {
		t.Error("a release with no archive of postgres accepted")
	}
	if err := CheckRelease(c, good, imagesFor(t, p, "6", "")); err == nil {
		t.Error("archives of another version accepted")
	}
	// An archive the plan does not name, or a second one for an image, is no part of the release.
	extra := imagesFor(t, p, "7", "")
	raw, err := os.ReadFile(filepath.Join(extra, "ctrlz_postgres.tar"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(extra, "again.tar"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := CheckRelease(c, good, extra); err == nil {
		t.Error("two archives of one image accepted")
	}
	stale := imagesFor(t, p, "7", "")
	if err := os.WriteFile(filepath.Join(stale, "old.tar"), tarOf(t, map[string]string{"manifest.json": `[{"RepoTags":["ctrlz/postgres:6"]}]`}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := CheckRelease(c, good, stale); err == nil {
		t.Error("an archive of an older tag accepted")
	}
}

// An image written as a variable is one this tree builds, so its default must say so: a third-party image behind
// a variable would skip the digest rule.
func TestImagePlanRefusesAThirdPartyDefault(t *testing.T) {
	for _, img := range []string{"${DB:-postgres:18}", "${DB:-docker.io/ctrlz/panel:1}", "${DB:-}", "${DB:-ctrlz/panel}"} {
		if _, err := ImagePlan([]byte("services:\n  db:\n    image: " + img + "\n")); err == nil {
			t.Errorf("%q accepted", img)
		}
	}
	if _, err := ImagePlan([]byte("services:\n  db:\n    image: ${DB:-ctrlz/panel:dev}\n")); err != nil {
		t.Errorf("an image of this tree: %v", err)
	}
}

func TestImagePlanRefusesAFloatingImage(t *testing.T) {
	for _, img := range []string{"mydb:18.7", "mydb", "docker.io/library/mydb:18@sha256:short"} {
		if _, err := ImagePlan([]byte("services:\n  db:\n    image: " + img + "\n")); err == nil {
			t.Errorf("%q accepted", img)
		}
	}
	two := "services:\n  a:\n    image: x/db:1@sha256:" + strings.Repeat("a", 64) + "\n  b:\n    image: y/db:1@sha256:" + strings.Repeat("b", 64) + "\n"
	if _, err := ImagePlan([]byte(two)); err == nil {
		t.Error("two repositories under one local name accepted")
	}
}

// A containerd image store writes an OCI layout, whose tag is an annotation of the index.
func TestArchiveTagsReadsTheOCILayout(t *testing.T) {
	dir := t.TempDir()
	idx := `{"manifests":[{"annotations":{"io.containerd.image.name":"docker.io/ctrlz/panel:9"}}]}`
	if err := os.WriteFile(filepath.Join(dir, "a.tar"), tarOf(t, map[string]string{"index.json": idx}), 0o644); err != nil {
		t.Fatal(err)
	}
	have, err := archiveTags(dir)
	if err != nil || !have["a.tar"]["ctrlz/panel:9"] {
		t.Errorf("%v %v", have, err)
	}
}

// J4-D1: a machine with no panel has no compose.env, so the image of a service comes from the staged tree's own release.yml. Only a local tag of the release comes
// back. Mutation: reading the image without the tag test lets a tree name the tag of another release, and without the shape test a digest or a variable through.
// The images are assembled from pieces, so this file names no reference of its own (the image-pin lint reads the literals).
func TestServiceImageTakesOnlyALocalTagOfTheRelease(t *testing.T) {
	p, err := ImagePlan(realCompose(t))
	if err != nil {
		t.Fatal(err)
	}
	const rel = "2.0.0"
	yml, err := RenderReleaseYML(p, rel)
	if err != nil {
		t.Fatal(err)
	}
	tree := func(body string) string {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "deploy", "compose"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "deploy", "compose", "release.yml"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	dir := tree(string(yml))
	for _, svc := range []string{"postgres", "clickhouse", "migrate", "worker"} {
		want := p.ImageOf[svc] + ":" + rel
		if got, err := ServiceImage(dir, svc, rel); err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", svc, got, err, want)
		}
	}
	svc := "postgres"
	one := func(image string) string { return "services:\n  " + svc + ":\n    image: " + image + "\n" }
	own := p.ImageOf[svc]
	digest := "@sha256:" + strings.Repeat("a", 64)
	for name, c := range map[string]struct{ body, svc, tag string }{
		"another tag":    {string(yml), svc, "2.0.1"},
		"a missing one":  {string(yml), "nosuch", rel},
		"a digest":       {one(own + ":" + rel + digest), svc, rel},
		"a variable":     {one("${PG:-" + own + ":" + rel + "}"), svc, rel},
		"another repo":   {one("docker.io/library/" + svc + ":" + rel), svc, rel},
		"not ctrlz/":     {one("evil/" + svc + ":" + rel), svc, rel},
		"an odd service": {string(yml), "../" + svc, rel},
		"an odd tag":     {string(yml), svc, rel + " --privileged"},
		"not yaml":       {"services: [", svc, rel},
	} {
		if got, err := ServiceImage(tree(c.body), c.svc, c.tag); err == nil {
			t.Errorf("%s: %q was taken", name, got)
		}
	}
	if _, err := ServiceImage(t.TempDir(), svc, rel); err == nil {
		t.Error("a tree with no release.yml was read")
	}
}
