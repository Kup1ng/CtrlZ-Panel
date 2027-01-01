package updates_test

import (
	"context"
	"path/filepath"
	"testing"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// ActiveBundle is the engine's half of the seam that the geoip importer reads to tell whether the nodes' files are its rows' (p6-catalog 10.1):
// it answers with the active version and the directory under the engine's own bundles directory, and says "none" for a kind that has no
// active version, so the importer publishes.
func TestActiveBundleNamesTheActiveVersionAndItsDirectory(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(7)}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	ctx := context.Background()
	if _, _, ok, err := k.eng.ActiveBundle(ctx, signv1.Kind_KIND_FILTERS); ok || err != nil {
		t.Fatalf("before any import: ok %v, error %v", ok, err)
	}
	const v = 202612041200
	k.put(k.archive(signv1.Kind_KIND_FILTERS, v, map[string]string{"sources.json": "{}"}, 4))
	k.tick()
	got, dir, ok, err := k.eng.ActiveBundle(ctx, signv1.Kind_KIND_FILTERS)
	if err != nil || !ok || got != v {
		t.Fatalf("version %d ok %v error %v, want %d", got, ok, err, v)
	}
	if want := filepath.Join(k.bundles, "filters", "202612041200"); dir != want {
		t.Fatalf("dir %q, want %q", dir, want)
	}
	if !k.exists("filters/202612041200/sources.json") {
		t.Fatal("the directory the engine names does not hold the version's files")
	}
	if _, _, ok, err := k.eng.ActiveBundle(ctx, signv1.Kind_KIND_GEOIP); ok || err != nil {
		t.Fatalf("a kind with no version: ok %v, error %v", ok, err)
	}
}
