package logos_test

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/logos"
)

// read decodes a file of the web package's logo folder, the source of the copies.
func read(t *testing.T, name string, into any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "packages", "icons", "logos", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, into); err != nil {
		t.Fatal(err)
	}
}

// TestSlugsMatchTheManifest holds slugs.txt to the manifest of the icon set: a logo added to or taken from packages/icons without making the list
// again would let the admin save a slug no page can draw, or refuse one that it can.
func TestSlugsMatchTheManifest(t *testing.T) {
	var m []struct {
		Slug string `json:"slug"`
	}
	read(t, "manifest.json", &m)
	var want []string
	for _, e := range m {
		want = append(want, e.Slug)
	}
	got := logos.Slugs()
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(want, got) {
		t.Fatalf("slugs.txt has %d slugs, the manifest %d; run packages/icons/scripts/logos.mjs", len(got), len(want))
	}
}

// TestServicesMatchTheReviewedTable catches a pair changed in one copy only (the gate would then judge another table than the page draws), a
// service listed twice, an icon the table names and the set lacks, and an icon bundled for no service.
func TestServicesMatchTheReviewedTable(t *testing.T) {
	var table struct {
		Map [][]string `json:"map"`
	}
	read(t, "services.json", &table)
	want := map[string]string{}
	for _, p := range table.Map {
		if len(p) != 2 {
			t.Fatalf("%q is not [service, icon]", p)
		}
		if _, twice := want[p[0]]; twice {
			t.Errorf("%s is in the table twice", p[0])
		}
		want[p[0]] = p[1]
	}
	got := logos.Services()
	if len(want) == 0 || !maps.Equal(want, got) {
		t.Fatalf("services_generated.go has %d services, services.json %d, or a pair differs; run packages/icons/scripts/logos.mjs", len(got), len(want))
	}
	used := map[string]bool{}
	for service, icon := range got {
		used[icon] = true
		if !logos.Known(icon) {
			t.Errorf("%s: icon %q is not in the icon set", service, icon)
		}
	}
	for _, s := range logos.Slugs() {
		if !used[s] {
			t.Errorf("icon %q is in the set and no service uses it", s)
		}
	}
}

func TestKnown(t *testing.T) {
	if !logos.Known("telegram") {
		t.Error("telegram is in the icon set")
	}
	for _, s := range []string{"", "nope", "../telegram", "Telegram", "telegram\ntidal", "tele"} {
		if logos.Known(s) {
			t.Errorf("%q is not a slug of the icon set", s)
		}
	}
}

// Names that are also another company's mark: a service of such a name must stay a letter until someone reviews a pair for it.
func TestNearNamesStayUnmapped(t *testing.T) {
	table := logos.Services()
	for _, id := range []string{"axios", "vox", "lumen", "alibaba-ir", "slack", "openai", "chatgpt", "not-a-service", ""} {
		if icon, ok := table[id]; ok {
			t.Errorf("%q has the icon %q", id, icon)
		}
	}
}
