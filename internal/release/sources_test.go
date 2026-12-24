package release

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const goodSources = `
inputs:
  - name: xray
    kind: file
    url: https://example.test/Xray-linux-64.zip
    licence: MPL-2.0
    size: 1234
    sha256: 0000000000000000000000000000000000000000000000000000000000000001
    announced: 2026-12-01
    version: v1
    latest_url: https://example.test/latest
  - name: postgres
    kind: image
    service: postgres
    licence: PostgreSQL
`

func TestParseSourcesAccepts(t *testing.T) {
	s, err := ParseSources([]byte(goodSources))
	if err != nil {
		t.Fatal(err)
	}
	in, ok := s.Find("xray")
	if !ok || !in.Pinned() {
		t.Fatalf("xray %+v", in)
	}
	if im, _ := s.Find("postgres"); im.Kind != KindImage {
		t.Error("image entry lost")
	}
}

func TestParseSourcesRefuses(t *testing.T) {
	replace := func(old, nw string) string { return strings.Replace(goodSources, old, nw, 1) }
	cases := map[string]string{
		"misspelt field":        replace("sha256:", "sha265:"),
		"plain http":            replace("https://example.test/Xray", "http://example.test/Xray"),
		"url with a user":       replace("https://example.test/Xray", "https://u:p@example.test/Xray"),
		"url with a query":      replace("Xray-linux-64.zip", "Xray-linux-64.zip?token=1"),
		"size without hash":     replace("    sha256: 0000000000000000000000000000000000000000000000000000000000000001\n", ""),
		"hash without size":     replace("    size: 1234\n", ""),
		"upper case hash":       replace("0000000000000000000000000000000000000000000000000000000000000001", "000000000000000000000000000000000000000000000000000000000000000A"),
		"short hash":            replace("0000000000000000000000000000000000000000000000000000000000000001", "00"),
		"size over the cap":     replace("size: 1234", "size: 99999999999"),
		"no licence":            replace("licence: MPL-2.0", "licence: ''"),
		"bad date":              replace("2026-12-01", "01/12/2026"),
		"bad kind":              replace("kind: file", "kind: dir"),
		"image with a url":      replace("service: postgres", "service: postgres\n    url: https://example.test/x"),
		"image with a hash":     replace("service: postgres", "service: postgres\n    sha256: 0000000000000000000000000000000000000000000000000000000000000001"),
		"image without service": replace("service: postgres\n", ""),
		"duplicate name":        goodSources + "  - name: xray\n    kind: image\n    service: x\n    licence: MIT\n",
		"bad name":              replace("name: xray", "name: X Ray"),
		"latest over http":      replace("latest_url: https://example.test/latest", "latest_url: http://example.test/latest"),
		"no inputs":             "inputs: []\n",
	}
	for name, text := range cases {
		if _, err := ParseSources([]byte(text)); !errors.Is(err, ErrSources) {
			t.Errorf("%s: err %v", name, err)
		}
	}
}

func TestAnnouncement(t *testing.T) {
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		announced string
		ok        bool
	}{{"", false}, {"2026-12-04", true}, {"2026-11-01", true}, {"2026-12-05", false}}
	for _, c := range cases {
		err := Source{Name: "x", Announced: c.announced}.Announcement(now)
		if (err == nil) != c.ok {
			t.Errorf("announced %q: %v", c.announced, err)
		}
		if !c.ok && !errors.Is(err, ErrNotAnnounced) {
			t.Errorf("announced %q: not ErrNotAnnounced: %v", c.announced, err)
		}
	}
}

// The registry file of the repository parses, and every third-party image of docker-compose.yml has an entry, so
// the owner is told about
// each image that the build pulls.
func TestSourcesFile(t *testing.T) {
	s, err := LoadSources(filepath.Join("..", "..", "tools", "release", "sources.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := ImagePlan(realCompose(t))
	if err != nil {
		t.Fatal(err)
	}
	covered := map[string]bool{}
	for _, in := range s.Inputs {
		if in.Kind == KindImage {
			covered[in.Service] = true
		}
	}
	for _, im := range plan.Images {
		if im.Source == "" {
			continue
		}
		any := false
		for _, svc := range im.Services {
			any = any || covered[svc]
		}
		if !any {
			t.Errorf("%s has no image entry in sources.yaml", im.Name)
		}
	}
	for _, name := range []string{"xray", "docker-ce", "docker-ce-cli", "containerd-io", "docker-compose-plugin"} {
		if _, ok := s.Find(name); !ok {
			t.Errorf("no entry %s", name)
		}
	}
}
