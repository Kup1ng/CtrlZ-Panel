package logos_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/logos"
)

// TestSlugsMatchTheManifest holds slugs.txt to the manifest of the icon set: a logo added to or taken from packages/icons without making the list
// again would let the admin save a slug no page can draw, or refuse one that it can.
func TestSlugsMatchTheManifest(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "packages", "icons", "logos", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m []struct {
		Slug string `json:"slug"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, e := range m {
		want = append(want, e.Slug)
	}
	got := logos.Slugs()
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(want, got) {
		t.Fatalf("slugs.txt has %d slugs, the manifest %d; make the list again from packages/icons/logos/manifest.json", len(got), len(want))
	}
}

func TestKnown(t *testing.T) {
	if !logos.Known("apache") {
		t.Error("apache is in the icon set")
	}
	for _, s := range []string{"", "nope", "../apache", "Apache"} {
		if logos.Known(s) {
			t.Errorf("%q is not a slug of the icon set", s)
		}
	}
}
