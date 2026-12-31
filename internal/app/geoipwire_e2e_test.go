package app_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/app"
	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/geoipimport"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/importer"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
	"github.com/Kup1ng/CtrlZ-Panel/internal/geoip"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// The worker-level test of the geoip class (p6-catalog 10.1, 10.2.1): a real engine over a real worker store, the registrations that
// wireGeoIP makes and nothing else of the class, and a fetch client that answers from memory. A DB-IP month goes through the fetch
// function and the importer to three active rows of geoip_versions, an active.json, and a signed bundle of country.mmdb and asn.mmdb that
// the engine holds as the active geoip version. The next month, with a known address in the wrong country, is refused and changes none
// of that. A restarted worker brings a lost active.json back at its first beat. Take the registration away and the first Tick records
// nothing for the class.

const (
	geoLicenceURL = "https://lic.example.org/LICENSE"
	geoCityURL    = "https://g.example.org/dbip-city-lite-%s.mmdb.gz"
	geoASNURL     = "https://g.example.org/dbip-asn-lite-%s.mmdb.gz"
	geoCountryURL = "https://g.example.org/dbip-country-lite-%s.mmdb.gz"
)

var geoLicence = []byte("CC BY 4.0 licence text.\n")

func geoHex(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// geoRegistryText is a registry with the one source of the class, announced, so that the fetch function may ask it (D100). The shipped one
// announces nothing.
func geoRegistryText() string {
	return fmt.Sprintf(`version: 1
defs: {}
sources:
  - id: dbip
    class: geoip
    urls:
      - %s
      - %s
      - %s
    format: mmdb
    licence: CC-BY-4.0
    licence_url: %s
    licence_sha256: %s
    notice: "n"
    period: 720h
    max_age: 120d
    expect_modes:
      ir_ipv4: {min: 1000, max: 10000000}
      ir_ipv6_64s: {min: 1000, max: 1000000000000}
    max_bytes: 67108864
    announced: "2026-12-01"
modes: {}
`, fmt.Sprintf(geoCityURL, "{yyyy-mm}"), fmt.Sprintf(geoASNURL, "{yyyy-mm}"), fmt.Sprintf(geoCountryURL, "{yyyy-mm}"), geoLicenceURL, geoHex(geoLicence))
}

func geoRegistry(t *testing.T) *source.Registry {
	t.Helper()
	reg, err := source.Parse([]byte(geoRegistryText()))
	if err != nil {
		t.Fatalf("registry: %v", err)
	}
	return reg
}

type geoNet struct {
	cidr string
	rec  mmdbtype.DataType
}

func geoBuild(t *testing.T, typ string, epoch time.Time, nets []geoNet) []byte {
	t.Helper()
	w, err := mmdbwriter.New(mmdbwriter.Options{DatabaseType: typ, IPVersion: 6, RecordSize: 24, BuildEpoch: epoch.Unix(), Description: map[string]string{"en": "fixture"}, Languages: []string{"en"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nets {
		_, ipn, err := net.ParseCIDR(n.cidr)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Insert(ipn, n.rec); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	if _, err := w.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func geoGz(b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, _ = w.Write(b)
	_ = w.Close()
	return buf.Bytes()
}

// geoSet makes the three files of one month, gzipped as DB-IP publishes them. wrongKnown gives the first two of the compiled-in known
// addresses, both Iranian, a country they do not have, which the importer refuses (10.1).
func geoSet(t *testing.T, epoch time.Time, wrongKnown bool) (city, asn, country []byte) {
	t.Helper()
	var cn []geoNet
	for i, k := range geoip.Known() {
		c := k.Country
		if wrongKnown && i < 2 {
			c = "ZZ"
		}
		cn = append(cn, geoNet{netip.PrefixFrom(k.Addr, k.Addr.BitLen()).String(), mmdbtype.Map{"country": mmdbtype.Map{"iso_code": mmdbtype.String(c)}}})
	}
	for _, p := range []string{"91.99.0.0/16", "2a01:5ec0::/32"} {
		cn = append(cn, geoNet{p, mmdbtype.Map{"country": mmdbtype.Map{"iso_code": mmdbtype.String("IR")}}})
	}
	cityRec := func(city, c string) mmdbtype.DataType {
		return mmdbtype.Map{"city": mmdbtype.Map{"names": mmdbtype.Map{"en": mmdbtype.String(city)}}, "country": mmdbtype.Map{"iso_code": mmdbtype.String(c)}}
	}
	asnRec := func(n uint32, org string) mmdbtype.DataType {
		return mmdbtype.Map{"autonomous_system_number": mmdbtype.Uint32(n), "autonomous_system_organization": mmdbtype.String(org)}
	}
	cityNets := []geoNet{{"8.8.8.0/24", cityRec("Mountain View", "US")}, {"2a00:1450::/32", cityRec("Dublin", "IE")}}
	asnNets := []geoNet{{"30.1.0.0/16", asnRec(15169, "Google LLC")}, {"30.2.0.0/16", asnRec(44244, "Iran Cell Service")}}
	return geoGz(geoBuild(t, "DBIP-City-Lite", epoch, cityNets)), geoGz(geoBuild(t, "DBIP-ASN-Lite", epoch, asnNets)),
		geoGz(geoBuild(t, "DBIP-Country-Lite", epoch, cn))
}

// geoGetter answers the fetch client's requests from memory and never touches a network.
type geoGetter struct {
	mu     sync.Mutex
	bodies map[string][]byte
	asked  int
}

func (g *geoGetter) set(u string, b []byte) {
	g.mu.Lock()
	g.bodies[u] = b
	g.mu.Unlock()
}

func (g *geoGetter) requests() int { g.mu.Lock(); defer g.mu.Unlock(); return g.asked }

func (g *geoGetter) Get(_ context.Context, req fetch.Request, dst io.Writer) (fetch.Response, error) {
	g.mu.Lock()
	g.asked++
	b, ok := g.bodies[req.URL]
	g.mu.Unlock()
	if !ok {
		return fetch.Response{}, &fetch.Error{Code: fetch.CodeRefused, Status: 404}
	}
	if int64(len(b)) > req.MaxBytes {
		return fetch.Response{}, &fetch.Error{Code: fetch.CodeTooLarge}
	}
	if _, err := dst.Write(b); err != nil {
		return fetch.Response{}, err
	}
	return fetch.Response{Status: 200}, nil
}

// serve puts one month's files where the fetch function will ask for them: this month and last month's names, since the function asks
// for this month first and falls back to the month before.
func (g *geoGetter) serve(city, asn, country []byte) {
	now := appclock.Now().UTC()
	for _, m := range []string{now.Format("2006-01"), now.AddDate(0, -1, 0).Format("2006-01")} {
		g.set(fmt.Sprintf(geoCityURL, m), city)
		g.set(fmt.Sprintf(geoASNURL, m), asn)
		g.set(fmt.Sprintf(geoCountryURL, m), country)
	}
}

// geoHost is a panel host as the engine sees it: the three directories, the root of trust and the panel's own signing key.
type geoHost struct {
	trust, bundles, inbox, geoip, key string
	// offline is the private half of catalog_offline, the key that signs a bundle built on the build machine (p6-catalog 13). A test that puts a
	// file in the inbox signs it with this.
	offline ed25519.PrivateKey
}

func newGeoHost(t *testing.T) geoHost {
	t.Helper()
	base := t.TempDir()
	h := geoHost{trust: filepath.Join(base, "trust"), bundles: filepath.Join(base, "bundles"), inbox: filepath.Join(base, "inbox"), geoip: filepath.Join(base, "geoip"), key: filepath.Join(base, "catalog_key")}
	for _, d := range []string{h.trust, h.bundles, h.inbox, h.geoip} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var pubs []*signv1.PublicKey
	var priv []ed25519.PrivateKey
	for i := 0; i < 5; i++ {
		p, pr, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pubs = append(pubs, &signv1.PublicKey{KeyId: manifest.KeyID(p), Ed25519: p})
		priv = append(priv, pr)
	}
	far := time.Now().Add(10 * 365 * 24 * time.Hour).Unix()
	root := &signv1.Root{Version: 1, ExpiresAt: far, Keys: pubs, Threshold: 2,
		RootKeyIds: [][]byte{pubs[0].KeyId, pubs[1].KeyId},
		Roles: []*signv1.RoleGrant{
			{Role: signv1.Role_ROLE_BUNDLE, KeyIds: [][]byte{pubs[0].KeyId, pubs[1].KeyId}, Threshold: 2, ExpiresAt: far},
			{Role: signv1.Role_ROLE_POLICY, KeyIds: [][]byte{pubs[2].KeyId}, Threshold: 1, ExpiresAt: far},
			{Role: signv1.Role_ROLE_CATALOG, KeyIds: [][]byte{pubs[3].KeyId, pubs[4].KeyId}, Threshold: 1, ExpiresAt: far},
		}}
	raw, err := trust.EncodeRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	keys := trust.CatalogKeys{Panel: []string{hex.EncodeToString(pubs[3].KeyId)}, Offline: []string{hex.EncodeToString(pubs[4].KeyId)}}
	kb, err := keys.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	pem, err := trust.MarshalPrivate(priv[3])
	if err != nil {
		t.Fatal(err)
	}
	for path, b := range map[string][]byte{filepath.Join(h.trust, "root.json"): raw, filepath.Join(h.trust, trust.CatalogKeysFile): kb, h.key: pem} {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	h.offline = priv[4]
	return h
}

// geoWorker is one start of the worker's update engine with the geoip class wired the way wireCatalog does it.
func geoWorker(t *testing.T, h geoHost, st *store.Store, reg *source.Registry, g fetch.Getter) *updates.Engine {
	t.Helper()
	return geoWorkerOn(t, h, st, reg, g, true)
}

// geoWorkerOn is geoWorker with the choice wireCatalog makes from the registry: online false is a host that must never fetch (the lab overlay), so
// the class has its importer and no fetch function and only a file in the inbox moves it.
func geoWorkerOn(t *testing.T, h geoHost, st *store.Store, reg *source.Registry, g fetch.Getter, online bool) *updates.Engine {
	t.Helper()
	return geoWorkerAt(t, h, st, reg, g, online, nil)
}

// geoWorkerAt is geoWorkerOn with the engine's own clock (nil reads the machine's).
func geoWorkerAt(t *testing.T, h geoHost, st *store.Store, reg *source.Registry, g fetch.Getter, online bool, now appclock.Func) *updates.Engine {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	disk, err := importer.OpenDisk(filepath.Join(t.TempDir(), "catalog"))
	if err != nil {
		t.Fatal(err)
	}
	cat, err := importer.New(importer.Config{DB: importer.PG{S: st}, Reg: reg, Disk: disk, Holder: uuid.NewString(), Log: log})
	if err != nil {
		t.Fatal(err)
	}
	f, err := fetcher.New(fetcher.Config{Registry: reg, State: cat.FetchState(), Now: appclock.Now, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	ucfg := updates.Config{
		DB: updates.PG{S: st}, Log: log, Holder: "w1", Now: now, // one name for both starts: a restarted worker takes back its own lease at once
		BundlesDir: h.bundles, InboxDir: h.inbox, TrustDir: h.trust, CatalogKeyFile: h.key, Catalog: g,
	}
	ucfg.Steppers = append(ucfg.Steppers, cat.Stepper())
	setEngine, err := app.WireGeoIPForTest(&ucfg, cat, h.geoip, reg, geoipimport.PG{S: st}, f, online, log)
	if err != nil {
		t.Fatal(err)
	}
	e, err := updates.New(ucfg)
	if err != nil {
		t.Fatal(err)
	}
	setEngine(e)
	return e
}

func TestWorkerImportsAFetchedGeoIPMonthAndKeepsTheActiveOneOnARefusal(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	st := d.Store(ctx, t, store.RoleWorker)
	h := newGeoHost(t)
	reg := geoRegistry(t)
	g := &geoGetter{bodies: map[string][]byte{geoLicenceURL: geoLicence}}
	g.serve(geoSet(t, appclock.Now().Add(-72*time.Hour), false))
	e := geoWorker(t, h, st, reg, g)

	if _, _, ok, err := e.ActiveBundle(ctx, signv1.Kind_KIND_GEOIP); ok || err != nil {
		t.Fatalf("before the first pass: ok %v, error %v", ok, err)
	}
	if err := e.Tick(ctx); err != nil {
		t.Fatalf("tick: %v", err)
	}
	if g.requests() == 0 {
		t.Fatal("the pass fetched nothing: the class has no fetch function")
	}

	// The engine holds an active geoip version and its directory has the two files a node loads and the signed manifest.
	version, dir, ok, err := e.ActiveBundle(ctx, signv1.Kind_KIND_GEOIP)
	if err != nil || !ok || version == 0 {
		t.Fatalf("active bundle: version %d ok %v error %v: the import did not reach updates.Publish", version, ok, err)
	}
	for _, n := range []string{"country.mmdb", "asn.mmdb", manifest.ArchiveManifestName} {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Errorf("the active bundle lacks %s: %v", n, err)
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, manifest.ArchiveManifestName))
	if err != nil {
		t.Fatal(err)
	}
	env, err := trust.DecodeEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	root, err := trust.ReadRootFile(filepath.Join(h.trust, "root.json"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.VerifyManifest(env, root, signv1.Kind_KIND_GEOIP, appclock.Now().Unix())
	if err != nil || m.GetVersion() != version || len(m.GetFiles()) != 2 {
		t.Fatalf("the manifest nodes are told of: version %d files %d error %v, want version %d and two files", m.GetVersion(), len(m.GetFiles()), err, version)
	}

	// Three active rows, and an active.json that names them.
	activeRows := func() map[string]string {
		t.Helper()
		var rows []store.GeoipVersion
		if err := st.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) { rows, err = g.GeoipVersionsActive(); return }); err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, r := range rows {
			out[r.Kind] = hex.EncodeToString(r.SHA256)
		}
		return out
	}
	rows := activeRows()
	if len(rows) != 3 || rows["city"] == "" || rows["asn"] == "" || rows["country"] == "" {
		t.Fatalf("active rows %v, want city, asn and country", rows)
	}
	activeJSON := func() []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(h.geoip, geoip.ActiveFile))
		if err != nil {
			t.Fatalf("active.json: %v", err)
		}
		return b
	}
	first := activeJSON()
	act, err := geoip.ParseActive(first)
	if err != nil || act.City != rows["city"] || act.ASN != rows["asn"] || act.Country != rows["country"] {
		t.Fatalf("active.json %+v (%v) does not name the active rows %v", act, err, rows)
	}
	if got := geoHex(mustRead(t, filepath.Join(dir, "country.mmdb"))); got != rows["country"] {
		t.Errorf("the published country file is %s, the active row's is %s", got, rows["country"])
	}
	cls := classRow(t, ctx, st, "geoip")
	if cls.ActiveVersion == nil || uint64(*cls.ActiveVersion) != version || cls.LastError != "" || cls.Failures != 0 {
		t.Fatalf("class row %+v, want the published version and no failure", cls)
	}

	// A month whose Country file has a known address in the wrong country is refused. The class says so and everything above stays.
	g.serve(geoSet(t, appclock.Now().Add(-24*time.Hour), true))
	for _, q := range []string{
		// The source's last success is old enough for the fetch function to ask again, and the class is due.
		`UPDATE ctrlz.catalog_sources SET last_success_at = now() - interval '40 days' WHERE id = 'dbip'`,
		`UPDATE ctrlz.update_status SET next_try_at = now() - interval '1 minute' WHERE class = 'geoip'`,
	} {
		if err := d.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	asked := g.requests()
	if err := e.Tick(ctx); err != nil {
		t.Fatalf("second tick: %v", err)
	}
	if g.requests() == asked {
		t.Fatal("the second pass fetched nothing, so the refusal was not exercised")
	}
	cls = classRow(t, ctx, st, "geoip")
	if cls.LastError != "bad_file" || cls.Failures != 1 {
		t.Fatalf("class row %+v, want the refusal (bad_file) counted once", cls)
	}
	if v2, dir2, ok, err := e.ActiveBundle(ctx, signv1.Kind_KIND_GEOIP); err != nil || !ok || v2 != version || dir2 != dir {
		t.Fatalf("after the refusal: version %d dir %q ok %v error %v, want %d %q", v2, dir2, ok, err, version, dir)
	}
	if cls.ActiveVersion == nil || uint64(*cls.ActiveVersion) != version {
		t.Errorf("the class no longer names the active version: %+v", cls)
	}
	var live []store.Bundle
	if err := st.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) { live, err = g.BundlesOfKind("geoip", 50); return }); err != nil {
		t.Fatal(err)
	}
	if len(live) != 1 {
		t.Errorf("%d geoip bundle rows after a refused month, want the one", len(live))
	}
	if got := activeRows(); got["city"] != rows["city"] || got["asn"] != rows["asn"] || got["country"] != rows["country"] {
		t.Errorf("active rows %v changed by a refused month, were %v", got, rows)
	}
	if !bytes.Equal(activeJSON(), first) {
		t.Error("active.json changed by a refused month")
	}

	// A worker that starts with active.json lost brings it back at its first beat (Maintain, at start).
	if err := os.Remove(filepath.Join(h.geoip, geoip.ActiveFile)); err != nil {
		t.Fatal(err)
	}
	e2 := geoWorker(t, h, st, reg, g)
	if err := e2.Tick(ctx); err != nil {
		t.Fatalf("tick of the restarted worker: %v", err)
	}
	if !bytes.Equal(activeJSON(), first) {
		t.Error("the restarted worker did not write active.json again from the rows")
	}
	if v3, _, ok, err := e2.ActiveBundle(ctx, signv1.Kind_KIND_GEOIP); err != nil || !ok || v3 != version {
		t.Errorf("the restarted worker's active version is %d (ok %v, error %v), want %d: a repair that only rewrites active.json must not publish again", v3, ok, err, version)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func classRow(t *testing.T, ctx context.Context, st *store.Store, class string) store.UpdateClass {
	t.Helper()
	var rows []store.UpdateClass
	if err := st.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) { rows, err = g.UpdateStatusAll(); return }); err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Class == class {
			return r
		}
	}
	t.Fatalf("no class row %s", class)
	return store.UpdateClass{}
}

// geoHeld is a worker with an active first month and a second one held for a person (the licence text changed).
type geoHeld struct {
	ctx     context.Context
	st      *store.Store
	d       *testpg.DB
	e       *updates.Engine
	h       geoHost
	held    store.CatalogRevision
	first   map[string]string
	v1      uint64
	rowsNow func() map[string]string
}

func newGeoHeld(t *testing.T) geoHeld {
	t.Helper()
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	t.Cleanup(cancel)
	d := c.NewDB(ctx, t)
	st := d.Store(ctx, t, store.RoleWorker)
	h := newGeoHost(t)
	reg := geoRegistry(t)
	g := &geoGetter{bodies: map[string][]byte{geoLicenceURL: geoLicence}}
	g.serve(geoSet(t, appclock.Now().Add(-72*time.Hour), false))
	e := geoWorker(t, h, st, reg, g)
	if err := e.Tick(ctx); err != nil {
		t.Fatalf("tick: %v", err)
	}
	v1, _, ok, err := e.ActiveBundle(ctx, signv1.Kind_KIND_GEOIP)
	if err != nil || !ok {
		t.Fatalf("the first month is not active: ok %v error %v", ok, err)
	}
	activeRows := func() map[string]string {
		t.Helper()
		var rows []store.GeoipVersion
		if err := st.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) { rows, err = g.GeoipVersionsActive(); return }); err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, r := range rows {
			out[r.Kind] = hex.EncodeToString(r.SHA256)
		}
		return out
	}
	first := activeRows()

	// The next month arrives with a changed licence text: held, and nothing active changes.
	g.set(geoLicenceURL, []byte("CC BY 4.0 licence text, revised.\n"))
	g.serve(geoSet(t, appclock.Now().Add(-24*time.Hour), false))
	for _, q := range []string{
		`UPDATE ctrlz.catalog_sources SET last_success_at = now() - interval '40 days' WHERE id = 'dbip'`,
		`UPDATE ctrlz.update_status SET next_try_at = now() - interval '1 minute' WHERE class = 'geoip'`,
	} {
		if err := d.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := e.Tick(ctx); err != nil {
		t.Fatalf("second tick: %v", err)
	}
	var held []store.CatalogRevision
	if err := st.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) { held, err = g.CatalogRevisionsByState("held", 10); return }); err != nil {
		t.Fatal(err)
	}
	if len(held) != 1 || held[0].SourceID != "dbip" {
		t.Fatalf("held revisions %+v, want the one month of dbip", held)
	}
	if got := activeRows(); got["country"] != first["country"] {
		t.Fatalf("a held month changed the active rows: %v, were %v", got, first)
	}
	// What the page of the class shows while the month waits.
	if row := classRow(t, ctx, st, "geoip"); row.LastError != "held" || row.AvailableNote == "" || row.ActiveVersion == nil || uint64(*row.ActiveVersion) != v1 {
		t.Fatalf("class row %+v while a month is held, want held with its reason and the first month's version %d", row, v1)
	}
	return geoHeld{ctx: ctx, st: st, d: d, e: e, h: h, held: held[0], first: first, v1: v1, rowsNow: activeRows}
}

// decide queues the admin's accept or reject of the held month as a catalog_request and lets the worker's next beat answer it.
func (g geoHeld) decide(t *testing.T, kind string) {
	t.Helper()
	params := `{"revision":"` + g.held.ID.String() + `"}`
	var req uuid.UUID
	sum := sha256.Sum256([]byte(params))
	if err := g.d.Scan(g.ctx, `INSERT INTO ctrlz.catalog_requests (kind, params, params_sha256) VALUES ($1, $2::jsonb, $3) RETURNING id`,
		[]any{kind, params, sum[:]}, &req); err != nil {
		t.Fatalf("queue the request: %v", err)
	}
	if err := g.e.Tick(g.ctx); err != nil {
		t.Fatalf("tick after the request: %v", err)
	}
	var state string
	var code *string
	if err := g.d.Scan(g.ctx, `SELECT state, error FROM ctrlz.catalog_requests WHERE id = $1`, []any{req}, &state, &code); err != nil {
		t.Fatal(err)
	}
	if state != "done" || code != nil {
		t.Fatalf("the %s request is %s with error %v", kind, state, code)
	}
}

// A month held for a person is released by the admin's accept through the catalogue's request path, which the worker routes to the geoip
// importer (p6-catalog 10.2.1 item 9). The three rows turn active, active.json names them and a new signed bundle is published; the catalogue's
// own accept would have marked the revision accepted and left all of that as it was. The class row of update_status follows (GEOW-r2-1).
func TestWorkerAcceptsAHeldGeoIPMonthThroughTheCatalogueRequest(t *testing.T) {
	g := newGeoHeld(t)
	g.decide(t, "accept")
	got := g.rowsNow()
	if len(got) != 3 || got["country"] == g.first["country"] || got["city"] == g.first["city"] || got["asn"] == g.first["asn"] {
		t.Fatalf("active rows %v after the accept, were %v: the held month was not activated", got, g.first)
	}
	act, err := geoip.ParseActive(mustRead(t, filepath.Join(g.h.geoip, geoip.ActiveFile)))
	if err != nil || act.City != got["city"] || act.ASN != got["asn"] || act.Country != got["country"] {
		t.Fatalf("active.json %+v (%v) does not name the accepted month %v", act, err, got)
	}
	v2, dir, ok, err := g.e.ActiveBundle(g.ctx, signv1.Kind_KIND_GEOIP)
	if err != nil || !ok || v2 <= g.v1 {
		t.Fatalf("active bundle version %d (was %d), ok %v, error %v: no new bundle was published", v2, g.v1, ok, err)
	}
	if h := geoHex(mustRead(t, filepath.Join(dir, "country.mmdb"))); h != got["country"] {
		t.Errorf("the published country file is %s, the active row's is %s", h, got["country"])
	}
	row := classRow(t, g.ctx, g.st, "geoip")
	if row.LastError != "" || row.AvailableNote != "" || row.ActiveVersion == nil || uint64(*row.ActiveVersion) != v2 {
		t.Fatalf("class row %+v after the accept, want no held note and the new version %d", row, v2)
	}
}

// The reject of the held month ends the wait too: the page must not keep showing `held` for a month nobody holds, and the active month stays.
func TestWorkerRejectsAHeldGeoIPMonthThroughTheCatalogueRequest(t *testing.T) {
	g := newGeoHeld(t)
	g.decide(t, "reject")
	if got := g.rowsNow(); len(got) != 3 || got["country"] != g.first["country"] || got["city"] != g.first["city"] || got["asn"] != g.first["asn"] {
		t.Fatalf("active rows %v after the reject, were %v: a rejected month changed what is active", got, g.first)
	}
	row := classRow(t, g.ctx, g.st, "geoip")
	if row.LastError != "" || row.AvailableNote != "" || row.ActiveVersion == nil || uint64(*row.ActiveVersion) != g.v1 {
		t.Fatalf("class row %+v after the reject, want no held note and the version %d still active", row, g.v1)
	}
}
