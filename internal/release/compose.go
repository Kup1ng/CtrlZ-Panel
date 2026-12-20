package release

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// The base docker-compose.yml names each third-party image by tag and digest, for development and CI, and a
// loaded archive may not carry that digest reference, so Compose would try to pull it (p6-ops finding 9).
// release.yml is generated beside it and gives every service a local tag that exists only because the
// installer loaded it, with pull_policy never, so no start can reach a registry (9.2).

var (
	pinnedRef  = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$`)
	versionRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	varImageRe = regexp.MustCompile(`^\$\{[A-Z0-9_]+:-([^}]+)\}$`)
	// ownRef is what a ${VAR:-default} image may default to: an image of this tree. Anything else behind a
	// variable would skip the digest rule and the announcement of a third-party image.
	ownRef = regexp.MustCompile(`^ctrlz/[a-z0-9._-]+:[A-Za-z0-9._-]+$`)
)

// ownImage is the one image of the five Go roles; a service that runs it gets CTRLZ_VERSION.
const ownImage = "ctrlz/panel"

// ImageSpec is one image of a release.
type ImageSpec struct {
	// Name is the repository of the local tag, ctrlz/<last element of the base repository>.
	Name string
	// Source is the pinned reference to pull, empty for an image built from this tree.
	Source string
	// Services run it.
	Services []string
}

// Tag is the local reference of the release.
func (i ImageSpec) Tag(version string) string { return i.Name + ":" + version }

// Plan is the images of a Compose file and which service runs which.
type Plan struct {
	Images    []ImageSpec
	ImageOf   map[string]string // service -> image name
	serviceNm []string
}

// ImagePlan reads the Compose text. A third-party image must be pinned by tag and digest (the same shape
// internal/deploy accepts); an image written as ${VAR:-default} is one this tree builds. Two services that run
// the same repository share one image: the five Go roles are one image, and the two Valkey servers another.
// That is a difference from the letter of 9.2, which says an image per service: five archives of the same
// bytes would be five times the size.
func ImagePlan(compose []byte) (*Plan, error) {
	var doc struct {
		Services map[string]struct {
			Image string `yaml:"image"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(compose, &doc); err != nil {
		return nil, fmt.Errorf("release: docker-compose.yml: %w", err)
	}
	if len(doc.Services) == 0 {
		return nil, errors.New("release: docker-compose.yml has no services")
	}
	byName := map[string]*ImageSpec{}
	p := &Plan{ImageOf: map[string]string{}}
	for svc, s := range doc.Services {
		ref := strings.TrimSpace(s.Image)
		source := ""
		if m := varImageRe.FindStringSubmatch(ref); m != nil {
			if !ownRef.MatchString(m[1]) {
				return nil, fmt.Errorf("release: the image of %s is a variable whose default is not an image of this tree", svc)
			}
			ref = m[1]
		} else if !pinnedRef.MatchString(ref) {
			return nil, fmt.Errorf("release: the image of %s is neither pinned by digest nor an image of this tree", svc)
		} else {
			source = ref
		}
		repo := ref
		if i := strings.IndexByte(repo, '@'); i >= 0 {
			repo = repo[:i]
		}
		if i := strings.LastIndexByte(repo, ':'); i >= 0 && !strings.Contains(repo[i:], "/") {
			repo = repo[:i]
		}
		repo = repo[strings.LastIndexByte(repo, '/')+1:]
		if repo == "" {
			return nil, fmt.Errorf("release: the image of %s has no repository", svc)
		}
		name := "ctrlz/" + repo
		sp, ok := byName[name]
		if !ok {
			sp = &ImageSpec{Name: name, Source: source}
			byName[name] = sp
		} else if sp.Source != source {
			return nil, fmt.Errorf("release: %s is two different images", name)
		}
		sp.Services = append(sp.Services, svc)
		p.ImageOf[svc] = name
		p.serviceNm = append(p.serviceNm, svc)
	}
	sort.Strings(p.serviceNm)
	for _, sp := range byName {
		sort.Strings(sp.Services)
		p.Images = append(p.Images, *sp)
	}
	sort.Slice(p.Images, func(i, j int) bool { return p.Images[i].Name < p.Images[j].Name })
	return p, nil
}

// RenderReleaseYML writes release.yml for the Plan: the same bytes for the same input.
func RenderReleaseYML(p *Plan, version string) ([]byte, error) {
	if !versionRe.MatchString(version) {
		return nil, errors.New("release: the release version is not usable as an image tag")
	}
	var b bytes.Buffer
	b.WriteString("# Written by ctrlz-release. Not edited by hand: a release has one, generated from docker-compose.yml.\n")
	b.WriteString("# Every image is a local tag the installer loaded from images/*.tar, and nothing is pulled.\n")
	b.WriteString("services:\n")
	for _, svc := range p.serviceNm {
		name := p.ImageOf[svc]
		fmt.Fprintf(&b, "  %s:\n", svc)
		fmt.Fprintf(&b, "    image: %s:%s\n", name, version)
		b.WriteString("    pull_policy: never\n")
		b.WriteString("    build: !reset null\n")
		if name == ownImage {
			b.WriteString("    environment:\n")
			fmt.Fprintf(&b, "      CTRLZ_VERSION: %q\n", version)
		}
	}
	return b.Bytes(), nil
}

// CheckRelease is check S5: release.yml covers every service of the Compose file with a local tag of this
// version, a policy of never and no build section, and images/ holds one archive for each image of the plan and
// no other, so no reference of the release can be pulled, none is missing and none is extra.
func CheckRelease(compose, releaseYML []byte, imagesDir string) error {
	_, err := releaseArchives(compose, releaseYML, imagesDir)
	return err
}

// releaseArchives is S5 and returns the file names of the archives that belong to the release, so a builder
// copies those and nothing else that happens to lie in the directory (release-images.sh never cleans its output).
func releaseArchives(compose, releaseYML []byte, imagesDir string) ([]string, error) {
	plan, err := ImagePlan(compose)
	if err != nil {
		return nil, err
	}
	var rel struct {
		Services map[string]struct {
			Image      string    `yaml:"image"`
			PullPolicy string    `yaml:"pull_policy"`
			Build      yaml.Node `yaml:"build"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(releaseYML, &rel); err != nil {
		return nil, fmt.Errorf("release: release.yml: %w", err)
	}
	version := ""
	for _, svc := range plan.serviceNm {
		r, ok := rel.Services[svc]
		if !ok {
			return nil, fmt.Errorf("release: release.yml has no entry for %s", svc)
		}
		name, tag, ok := strings.Cut(r.Image, ":")
		if !ok || name != plan.ImageOf[svc] || strings.ContainsAny(r.Image, "@") || !versionRe.MatchString(tag) {
			return nil, fmt.Errorf("release: the image of %s is not a local tag of %s", svc, plan.ImageOf[svc])
		}
		if version == "" {
			version = tag
		} else if tag != version {
			return nil, fmt.Errorf("release: %s has the tag %s, the release is %s", svc, tag, version)
		}
		if r.PullPolicy != "never" {
			return nil, fmt.Errorf("release: %s has a pull policy other than never", svc)
		}
		if r.Build.Tag != "!reset" || r.Build.Kind != yaml.ScalarNode || r.Build.Value != "null" {
			return nil, fmt.Errorf("release: %s keeps a build section", svc)
		}
	}
	if len(rel.Services) != len(plan.serviceNm) {
		return nil, errors.New("release: release.yml names a service the Compose file does not have")
	}
	byFile, err := archiveTags(imagesDir)
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, im := range plan.Images {
		want[im.Tag(version)] = true
	}
	carried := map[string]string{}
	var files []string
	for name, tags := range byFile {
		if len(tags) == 0 {
			return nil, fmt.Errorf("release: images/%s carries no tag", name)
		}
		for t := range tags {
			if !want[t] {
				return nil, fmt.Errorf("release: images/%s carries %s, which the plan does not name", name, t)
			}
			if prev, dup := carried[t]; dup {
				return nil, fmt.Errorf("release: images/%s and images/%s both carry %s", prev, name, t)
			}
			carried[t] = name
		}
		files = append(files, name)
	}
	for _, im := range plan.Images {
		if carried[im.Tag(version)] == "" {
			return nil, fmt.Errorf("release: images/ has no archive carrying %s", im.Tag(version))
		}
	}
	sort.Strings(files)
	// A lab image in a release for a real host (labimage.go). Last, so the plan's own refusals keep their words.
	if err := refuseLabImages(imagesDir, files, builderIsLab); err != nil {
		return nil, err
	}
	return files, nil
}

// archiveTags returns, for each image archive of the directory (top level only), the tags it carries, read
// from its manifest.json (the Docker save layout) and its index.json (the OCI layout a containerd image store
// writes). Only those two small files are read; the layers are skipped.
func archiveTags(dir string) (map[string]map[string]bool, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.tar"))
	if err != nil {
		return nil, err
	}
	out := map[string]map[string]bool{}
	for _, p := range files {
		have := map[string]bool{}
		if err := tagsOf(p, have); err != nil {
			return nil, fmt.Errorf("release: %s: %w", filepath.Base(p), err)
		}
		out[filepath.Base(p)] = have
	}
	return out, nil
}

func tagsOf(path string, have map[string]bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	tr := tar.NewReader(f)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		switch strings.TrimPrefix(h.Name, "./") {
		case "manifest.json":
			var list []struct {
				RepoTags []string `json:"RepoTags"`
			}
			if err := json.NewDecoder(io.LimitReader(tr, 1<<20)).Decode(&list); err != nil {
				return errors.New("manifest.json does not decode")
			}
			for _, e := range list {
				for _, t := range e.RepoTags {
					have[t] = true
				}
			}
		case "index.json":
			var idx struct {
				Manifests []struct {
					Annotations map[string]string `json:"annotations"`
				} `json:"manifests"`
			}
			if err := json.NewDecoder(io.LimitReader(tr, 1<<20)).Decode(&idx); err != nil {
				return errors.New("index.json does not decode")
			}
			for _, m := range idx.Manifests {
				if t := m.Annotations["io.containerd.image.name"]; t != "" {
					have[strings.TrimPrefix(t, "docker.io/")] = true
				}
			}
		}
	}
}

// maxReleaseYML bounds the file ServiceImage reads: the release's own file is a few KiB, so a larger one is not what the builder wrote.
const maxReleaseYML = 1 << 20

// serviceNameRe is a Compose service name as the Compose file spells them.
var serviceNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// ServiceImage is the image of one service of a release tree, read from the tree's own deploy/compose/release.yml and not from Docker Compose. A machine with no
// panel has no compose.env, which every `docker compose config` of the host scripts needs, so the rehearsal of such a machine cannot ask Compose for an image (J4-D1).
// release.yml is the file the installer loaded the images by, so it names the tag that exists on the host. The answer is a local tag of this tree
// (ctrlz/<name>:<tag>, the shape of ownRef) whose tag is the release name the caller got from the verified manifest; a digest, a variable, another tag or another
// repository is refused, so the file of a tree cannot name an image the release did not load.
func ServiceImage(releaseDir, service, tag string) (string, error) {
	if !serviceNameRe.MatchString(service) {
		return "", errors.New("release: not a service name")
	}
	if !versionRe.MatchString(tag) {
		return "", errors.New("release: the release name is not usable as an image tag")
	}
	f, err := os.Open(filepath.Join(releaseDir, "deploy", "compose", "release.yml"))
	if err != nil {
		return "", errors.New("release: release.yml cannot be read")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxReleaseYML+1))
	if err != nil || len(b) > maxReleaseYML {
		return "", errors.New("release: release.yml cannot be read or is over its size limit")
	}
	var doc struct {
		Services map[string]struct {
			Image string `yaml:"image"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return "", errors.New("release: release.yml does not read")
	}
	s, ok := doc.Services[service]
	if !ok {
		return "", fmt.Errorf("release: release.yml has no service %s", service)
	}
	img := strings.TrimSpace(s.Image)
	if strings.ContainsAny(img, "@$") || !ownRef.MatchString(img) {
		return "", fmt.Errorf("release: the image of %s is not a local tag of this tree", service)
	}
	if _, got, _ := strings.Cut(img, ":"); got != tag {
		return "", fmt.Errorf("release: the image of %s has the tag %s, the release is %s", service, got, tag)
	}
	return img, nil
}
