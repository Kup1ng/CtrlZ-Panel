package app_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/app"
	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/offline"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// firstCatalogueBase is catalogTestBase brought up to the floors of S11, which the worker's wiring applies, with the seeded never-proxied
// rows in it, of which a release must keep 95 percent.
func firstCatalogueBase(t *testing.T) fstest.MapFS {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "migrations", "seed", "catalog_no_redirect_domain.json"))
	if err != nil {
		t.Fatal(err)
	}
	var seed struct {
		Rows [][]string `json:"rows"` // pattern, scope
	}
	if err := json.Unmarshal(raw, &seed); err != nil || len(seed.Rows) == 0 {
		t.Fatalf("the seeded never-proxied rows: %d, %v", len(seed.Rows), err)
	}
	var nr, prot, deny strings.Builder
	for i := range check.FloorNoRedirect + 50 {
		fmt.Fprintf(&nr, "domain nr%06d.example.org\n", i)
	}
	for _, r := range seed.Rows {
		fmt.Fprintf(&nr, "%s %s\n", r[1], r[0])
	}
	for i := range check.FloorProtected + 20 {
		fmt.Fprintf(&prot, "pr%03d.example.net\n", i)
	}
	for i := range check.FloorDenylist + 10 {
		fmt.Fprintf(&deny, "cdn%02d.example.net\n", i)
	}
	f := catalogTestBase(prot.String())
	f[base.FileNoRedirect] = &fstest.MapFile{Data: []byte(nr.String())}
	f[base.FileDenylist] = &fstest.MapFile{Data: []byte(deny.String())}
	return f
}

// packedBaseAlone is the build machine's work on a base: the directory of `catalog fetch --base-only`, the bundle of `build dir`, the
// signature of catalog_offline and the file of `pack`.
func packedBaseAlone(t *testing.T, ctx context.Context, h geoHost, reg *source.Registry, baseFS fstest.MapFS) []byte {
	t.Helper()
	in := filepath.Join(t.TempDir(), "in")
	if _, err := (offline.Fetch{
		Check: offline.Check{Class: source.ClassServices, Registry: reg, Now: appclock.Now, BaseOnly: true}, Out: in, Base: baseFS,
	}).Run(ctx); err != nil {
		t.Fatalf("the directory of the base alone: %v", err)
	}
	inputs, err := release.CollectDir(in)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "services")
	now := appclock.Now().Unix()
	version := release.NextVersion(now, 0)
	if _, err := release.BuildDir(dir, release.Params{
		Kind: signv1.Kind_KIND_SERVICES, Version: version, MinVersion: version, CreatedAt: now,
		ExpiresAt: release.ExpiryFor(signv1.Kind_KIND_SERVICES, now),
	}, inputs); err != nil {
		t.Fatalf("build dir: %v", err)
	}
	raw, err := os.ReadFile(release.UnsignedPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	envelope := &signv1.Envelope{}
	if err := protojson.Unmarshal(raw, envelope); err != nil {
		t.Fatal(err)
	}
	offlineSigner(h)(envelope)
	signed, err := protojson.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, release.ManifestFile), signed, 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "services.ctrlz")
	if _, err := release.Pack(release.PackOptions{Dir: dir, RootPath: filepath.Join(h.trust, "root.json"), Out: out, Now: now}); err != nil {
		t.Fatalf("pack: %v", err)
	}
	file, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return file
}

// The first catalogue of a live panel (D100, docs/runbooks/first-catalogue.md): a seeded database with no catalogue version, the worker's
// own wiring (the shipped registry, the floors on) and a bundle of the base alone, put in the inbox as `ctrlz bundle import` leaves it, a
// file with no upload row. After one beat the file's row is active with origin cli and signer offline, one version is current and the class
// names it, and no source but the base and its own cuts has a revision.
//
// Mutations that fail it: a services bundle with no source refused or not released; a first base held for a person; a build that the floors
// or the seeded rows refuse; a release the real schema or its grants refuse.
func TestABaseAloneBundleMakesTheFirstCatalogueThroughTheWorker(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	st := d.Store(ctx, t, store.RoleWorker)
	h := newGeoHost(t)
	reg, err := source.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	if got := catalogVersions(t, ctx, d); got != "" {
		t.Fatalf("the seeded database has catalogue versions already: %q", got)
	}

	ucfg, err := app.WireCatalogOnForTest(reg, filepath.Join(t.TempDir(), "catalog"), st)
	if err != nil {
		t.Fatal(err)
	}
	// Only the inbox moves a class, as on a panel whose registry announces no source.
	ucfg.Fetchers = nil
	ucfg.Catalog = &geoGetter{bodies: map[string][]byte{}}
	ucfg.DB, ucfg.Log, ucfg.Holder = updates.PG{S: st}, slog.New(slog.DiscardHandler), "w1"
	ucfg.BundlesDir, ucfg.InboxDir, ucfg.TrustDir, ucfg.CatalogKeyFile = h.bundles, h.inbox, h.trust, h.key
	e, err := updates.New(ucfg)
	if err != nil {
		t.Fatal(err)
	}

	file := packedBaseAlone(t, ctx, h, reg, firstCatalogueBase(t))
	sum := sha256.Sum256(file)
	if err := os.WriteFile(filepath.Join(h.inbox, hex.EncodeToString(sum[:])+".ctrlz"), file, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := e.Tick(ctx); err != nil {
		t.Fatalf("tick: %v", err)
	}

	var rows []store.Bundle
	if err := st.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) { rows, err = g.BundlesOfKind("services", 10); return }); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].State != "active" || rows[0].Origin != "cli" || rows[0].Signer != "offline" || rows[0].ErrorCode != "" {
		t.Fatalf("the bundle rows are %+v, want one, active, from the cli and signed offline", rows)
	}
	released := newestVersion(t, ctx, d)
	if got, want := catalogVersions(t, ctx, d), fmt.Sprintf("%d:current", released); got != want {
		t.Fatalf("catalog_versions = %q, want one current version", got)
	}
	cls := classRow(t, ctx, st, "services")
	if cls.Failures != 0 || cls.LastError != "" || cls.State != "ok" || cls.ActiveVersion == nil || *cls.ActiveVersion != released {
		t.Fatalf("class row %+v, want ok with version %d active", cls, released)
	}
	var others, neverProxied int64
	if err := d.Scan(ctx, `SELECT count(*) FROM ctrlz.catalog_revisions WHERE source_id <> 'base' AND source_id NOT LIKE 'own/%'`, nil, &others); err != nil {
		t.Fatal(err)
	}
	if err := d.Scan(ctx, `SELECT count(*) FROM ctrlz.catalog_no_redirect_domain`, nil, &neverProxied); err != nil {
		t.Fatal(err)
	}
	if others != 0 || neverProxied < check.FloorNoRedirect {
		t.Fatalf("%d revisions of another source and %d never-proxied rows, want none and at least %d", others, neverProxied, check.FloorNoRedirect)
	}
}
