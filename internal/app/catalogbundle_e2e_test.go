package app_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/app"
	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// packBundle packs files into the archive the build machine makes for a kind: one manifest that lists every file with its hash, created `age` ago
// and good for 90 days from then, at the version of a moment `ahead` of now, signed by sign. It is the part of geoBundleAged that does not depend on
// the kind, so the offline bundles of the catalogue classes are packed the way the geoip ones are.
func packBundle(t *testing.T, kind signv1.Kind, files map[string][]byte, ahead, age time.Duration, sign func(*signv1.Envelope)) (archive []byte, version uint64) {
	t.Helper()
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	now := appclock.Now()
	version = manifest.VersionNumber(now.Add(ahead).Unix())
	created := now.Add(-age).Unix()
	m := &signv1.Manifest{Kind: kind, Version: version, MinVersion: 1, CreatedAt: created, ExpiresAt: created + 90*86_400, Tag: "bundle"}
	for _, n := range names {
		sum := sha256.Sum256(files[n])
		m.Files = append(m.Files, &signv1.FileEntry{Path: n, Sha256: sum[:], Size: uint64(len(files[n]))})
	}
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	envelope := &signv1.Envelope{PayloadType: manifest.ManifestPayloadType(kind), Payload: payload}
	sign(envelope)
	var buf bytes.Buffer
	if err := manifest.WriteArchive(&buf, envelope, m, func(p string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(files[p])), nil }); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), version
}

// offlineSigner signs with catalog_offline, the key of a bundle built on the build machine.
func offlineSigner(h geoHost) func(*signv1.Envelope) {
	return func(envelope *signv1.Envelope) {
		pub := h.offline.Public().(ed25519.PublicKey)
		envelope.Signatures = append(envelope.Signatures, &signv1.Signature{KeyId: manifest.KeyID(pub), Sig: ed25519.Sign(h.offline, manifest.SigningInput(envelope.PayloadType, envelope.Payload))})
	}
}

// The two URLs the fetcher asks for the filters source of these tests (sources.yaml), whose bodies the build machine's getter serves.
const (
	nocoinLicenceURL = "https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/LICENSE"
	nocoinListURL    = "https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/hosts.txt"
)

// filtersBundleFiles is what the build machine's fetch writes for the filters class when nocoin answers with the list: sources.json, the licence and
// the list, made by the real fetcher so the layout is the one the importer reads.
func filtersBundleFiles(t *testing.T, reg *source.Registry, list string) map[string][]byte {
	t.Helper()
	g := &geoGetter{bodies: map[string][]byte{nocoinLicenceURL: []byte(catalogTestLicence), nocoinListURL: []byte(list)}}
	f, err := fetcher.New(fetcher.Config{Registry: reg, State: bundleSource{}, Now: appclock.Now})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "bundle")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := f.Func(source.ClassFilters)(context.Background(), g, dir); err != nil {
		t.Fatalf("the build machine's fetch: %v", err)
	}
	files := map[string][]byte{}
	err = filepath.WalkDir(dir, func(p string, de fs.DirEntry, err error) error {
		if err != nil || de.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(p)
		files[filepath.ToSlash(rel)] = b
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := files["sources.json"]; !ok || len(files) < 3 {
		t.Fatalf("the fetch wrote %d files: no source was fetched", len(files))
	}
	return files
}

// catalogBundleWorld is a worker's database with a current catalogue version of the importer's own release, the host directories and the admin that
// the upload rows name.
type catalogBundleWorld struct {
	t       *testing.T
	ctx     context.Context
	d       *testpg.DB
	st      *store.Store
	h       geoHost
	reg     *source.Registry
	rig     *catalogRig
	catDir  string
	admin   uuid.UUID
	current int64
}

func newCatalogBundleWorld(t *testing.T, ctx context.Context, d *testpg.DB, st *store.Store) *catalogBundleWorld {
	t.Helper()
	w := &catalogBundleWorld{t: t, ctx: ctx, d: d, st: st, h: newGeoHost(t), reg: onlineCatalogRegistry(t), catDir: filepath.Join(t.TempDir(), "catalog"), admin: uuid.New()}
	dropSeedPatternConflicts(t, ctx, d)
	w.rig = newCatalogRig(t, ctx, d, st, w.reg, w.catDir, catalogTestBase("p1.example\np2.example\n"))
	w.rig.step()
	w.current = w.rig.requireCurrent("the importer's own release", 0)
	if err := d.Exec(ctx, `INSERT INTO ctrlz.admin_users (id, username, password_hash) VALUES ($1, 'catalog-bundle-admin', 'x')`, w.admin.String()); err != nil {
		t.Fatalf("the admin of the uploads: %v", err)
	}
	return w
}

// upload puts one signed file in the inbox with its upload row `received`, lets one beat of e take it, and returns the row's state and code.
func (w *catalogBundleWorld) upload(e *updates.Engine, file []byte) (state, code string) {
	w.t.Helper()
	var id uuid.UUID
	sum := sha256.Sum256(file)
	if err := w.d.Scan(w.ctx, `INSERT INTO ctrlz.bundle_uploads (admin_id, size_bytes, sha256, state) VALUES ($1, $2, $3, 'received') RETURNING id`,
		[]any{w.admin.String(), int64(len(file)), sum[:]}, &id); err != nil {
		w.t.Fatalf("the upload row: %v", err)
	}
	if err := os.WriteFile(filepath.Join(w.h.inbox, hex.EncodeToString(sum[:])+".ctrlz"), file, 0o644); err != nil {
		w.t.Fatal(err)
	}
	if err := e.Tick(w.ctx); err != nil {
		w.t.Fatalf("tick: %v", err)
	}
	if left, err := os.ReadDir(w.h.inbox); err != nil || len(left) != 0 {
		w.t.Fatalf("the inbox holds %d entries after the beat (%v), want none", len(left), err)
	}
	if err := w.d.Scan(w.ctx, `SELECT state, coalesce(error_code, '') FROM ctrlz.bundle_uploads WHERE id = $1`, []any{id}, &state, &code); err != nil {
		w.t.Fatal(err)
	}
	return state, code
}

// bundleOf is the row of a version of a kind, or fails the test.
func (w *catalogBundleWorld) bundleOf(kind string, version uint64) store.Bundle {
	w.t.Helper()
	var rows []store.Bundle
	if err := w.st.WithGlobal(w.ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) { rows, err = g.BundlesOfKind(kind, 100); return }); err != nil {
		w.t.Fatal(err)
	}
	for _, b := range rows {
		if b.Version == int64(version) {
			return b
		}
	}
	w.t.Fatalf("no bundles row of kind %s at version %d: %+v", kind, version, rows)
	return store.Bundle{}
}

func (w *catalogBundleWorld) alerts() int64 {
	w.t.Helper()
	var n int64
	if err := w.d.Scan(w.ctx, `SELECT count(*) FROM ctrlz.alerts`, nil, &n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

func sameVersion(a, b *int64) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// T-348 (d), p6-ops 6.2 and 6.4 and p6-catalog 6.1, an offline filters bundle over the real SQL. The engine is made from the real importers of a
// catalogue that has a current version (the importer's own release, floors off as in its other tests), with no fetch function, so only the inbox moves
// the class.
//
// A file signed with catalog_offline carries a nocoin list as the build machine's fetcher writes it. After the beat the upload row is `taken`, the file's
// bundles row has origin `upload`, signer `offline` and state `active`, the class row names the catalogue version that the release made (the importer's
// answer, which is not the file's own version number) with no failure, and catalog_versions holds the new version as current and the one before as
// previous. The importer accepted the list, built and released: a new revision of a source that passes the rules of 6.3 is accepted by itself, and only a
// base is held for a person.
//
// A second file verifies and carries a directory the importer cannot read (a sources.json that is not JSON): the importer answers failed(bad_file). The
// upload row ends `failed` with bad_file, the file's own row `failed` with the same code, the class row counts one failure with bad_file and keeps the
// active version, and catalog_versions, the active bundles row and the number of alerts are as they were (one failure raises no alert).
//
// Mutations that fail it: an upload row that is not answered; a file whose row is not made active, or active with another origin; a class row that names
// the file's version number instead of the release's; no release after the accepted revision; a failed import that leaves its row staged or active,
// makes a version, or moves the class row's active version; a failure that is not counted.
func TestAnOfflineFiltersBundleOverRealSQLMovesTheCatalogueAndARefusedOneKeepsIt(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	st := d.Store(ctx, t, store.RoleWorker)
	w := newCatalogBundleWorld(t, ctx, d, st)

	// The real importers of the same catalogue, and no fetch function.
	e := updateWorker(t, w.h, st, nil, w.rig.cat.Importer(source.ClassFilters), w.rig.cat.Importer(source.ClassServices))

	files := filtersBundleFiles(t, w.reg, "0.0.0.0 a0.example\n0.0.0.0 a1.example\n0.0.0.0 a2.example\n")
	file, fileVersion := packBundle(t, signv1.Kind_KIND_FILTERS, files, 0, 0, offlineSigner(w.h))
	state, code := w.upload(e, file)
	if state != "taken" || code != "" {
		t.Fatalf("the good bundle: upload row %s with %q, want taken: %s", state, code, w.rig.explain())
	}
	released := w.rig.requireCurrent("the offline filters bundle", w.current)
	wantVersions := strconv.FormatInt(w.current, 10) + ":previous," + strconv.FormatInt(released, 10) + ":current"
	if got := catalogVersions(t, ctx, d); got != wantVersions {
		t.Fatalf("catalog_versions = %q, want %q", got, wantVersions)
	}
	own := w.bundleOf("filters", fileVersion)
	if own.Origin != "upload" || own.Signer != "offline" || own.State != "active" || own.ErrorCode != "" || own.ActivatedAt == nil {
		t.Fatalf("the file's row is %+v, want origin upload, signer offline and state active", own)
	}
	cls := classRow(t, ctx, st, "filters")
	if cls.Failures != 0 || cls.LastError != "" || cls.State != "ok" || cls.ActiveVersion == nil || *cls.ActiveVersion != released {
		t.Fatalf("class row %+v, want ok with the released catalogue version %d active", cls, released)
	}

	// A bundle that verifies and that the importer refuses.
	versionsBefore := catalogVersions(t, ctx, d)
	alertsBefore := w.alerts()
	badFile, badVersion := packBundle(t, signv1.Kind_KIND_FILTERS, map[string][]byte{"sources.json": []byte("this is not json")}, time.Hour, 0, offlineSigner(w.h))
	state, code = w.upload(e, badFile)
	if state != "failed" || code != "bad_file" {
		t.Fatalf("the refused bundle: upload row %s with %q, want failed with bad_file", state, code)
	}
	if row := w.bundleOf("filters", badVersion); row.State != "failed" || row.ErrorCode != "bad_file" || row.Origin != "upload" {
		t.Fatalf("the refused file's row is %+v, want failed with bad_file", row)
	}
	if again := w.bundleOf("filters", fileVersion); again.State != "active" || again.ActivatedAt == nil {
		t.Fatalf("the active row after a refusal is %+v, want active", again)
	}
	cls = classRow(t, ctx, st, "filters")
	if cls.Failures != 1 || cls.LastError != "bad_file" || cls.State != "failing" || cls.ActiveVersion == nil || *cls.ActiveVersion != released {
		t.Fatalf("class row %+v after a refusal, want one failure with bad_file and the version %d still in force", cls, released)
	}
	if got := catalogVersions(t, ctx, d); got != versionsBefore {
		t.Fatalf("catalog_versions = %q after a refusal, was %q", got, versionsBefore)
	}
	if got := w.alerts(); got != alertsBefore {
		t.Fatalf("%d alerts after one refusal, were %d", got, alertsBefore)
	}
}

// T-348 (d) over the worker's own wiring: the engine is the one wireCatalogOn builds (its importers have no lab flag, so a release would have to meet the
// floors of S11), with the fetch functions taken off so that only the inbox moves a class. A services bundle signed with catalog_offline carries a base
// that differs from the accepted one. The code holds it for a person (8.1: every base after the first waits, whatever the gate said), and so:
//   - the upload row is `taken`, the file's bundles row keeps origin `upload` and state `staged` (nothing is made active until a person accepts), the
//     class row is a success carrying the note `held` (no failure), and the active version of the class and catalog_versions are as they were; one held
//     base revision exists next to the one accepted;
//   - a second services bundle whose sources.json is not JSON ends `failed` with bad_file in its upload row and its own row, the class row counts one
//     failure with bad_file, and the held revision, the held file's row and catalog_versions are unchanged.
//
// What this test does not show is a release by a bundle over the wiring: a release would build with the floors of S11 (100,000 never-proxied rows),
// which no small test base meets, so the movement of the catalogue by a bundle is the test above, with the importer the release tests use.
//
// Mutations that fail it: a held base that is activated or made current; a held answer recorded as a failure; an upload row left received; a refused file
// that leaves a row staged or active; a failure not counted; a wiring that registers no services importer (the file stays staged and the class says
// no_importer instead of held).
func TestAnOfflineServicesBundleOverTheWorkerWiringIsHeldForAPerson(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	st := d.Store(ctx, t, store.RoleWorker)
	w := newCatalogBundleWorld(t, ctx, d, st)

	ucfg, err := app.WireCatalogOnForTest(w.reg, w.catDir, st)
	if err != nil {
		t.Fatal(err)
	}
	// Only the inbox moves a class: the wiring's fetch functions are taken off, as a host with no source has none.
	ucfg.Fetchers = nil
	ucfg.Catalog = &geoGetter{bodies: map[string][]byte{}}
	ucfg.DB, ucfg.Log, ucfg.Holder = updates.PG{S: st}, slog.New(slog.DiscardHandler), "w1"
	ucfg.BundlesDir, ucfg.InboxDir, ucfg.TrustDir, ucfg.CatalogKeyFile = w.h.bundles, w.h.inbox, w.h.trust, w.h.key
	e, err := updates.New(ucfg)
	if err != nil {
		t.Fatal(err)
	}

	revisions := func(state string) int64 {
		t.Helper()
		var n int64
		if err := d.Scan(ctx, `SELECT count(*) FROM ctrlz.catalog_revisions WHERE source_id = 'base' AND state = $1`, []any{state}, &n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if revisions("accepted") != 1 || revisions("held") != 0 {
		t.Fatalf("base revisions before the bundle: %s", w.rig.explain())
	}
	versionsBefore := catalogVersions(t, ctx, d)
	classBefore := classRow(t, ctx, st, "services")

	services := map[string][]byte{"sources.json": []byte(`{"version":1,"class":"services","sources":[]}`)}
	for n, f := range catalogTestBase("p1.example\n") {
		services["base/"+n] = f.Data
	}
	file, fileVersion := packBundle(t, signv1.Kind_KIND_SERVICES, services, 0, 0, offlineSigner(w.h))
	state, code := w.upload(e, file)
	if state != "taken" || code != "" {
		t.Fatalf("the base bundle: upload row %s with %q, want taken: %s", state, code, w.rig.explain())
	}
	if revisions("accepted") != 1 || revisions("held") != 1 {
		t.Fatalf("base revisions after the bundle: %d accepted and %d held, want 1 and 1: %s", revisions("accepted"), revisions("held"), w.rig.explain())
	}
	own := w.bundleOf("services", fileVersion)
	if own.Origin != "upload" || own.Signer != "offline" || own.State != "staged" || own.ActivatedAt != nil {
		t.Fatalf("the file's row is %+v, want origin upload, signer offline and state staged", own)
	}
	cls := classRow(t, ctx, st, "services")
	if cls.Failures != 0 || cls.LastError != "held" || cls.AvailableNote == "" || !sameVersion(cls.ActiveVersion, classBefore.ActiveVersion) {
		t.Fatalf("class row %+v, want a success with the note held and the active version of %+v", cls, classBefore)
	}
	if got := catalogVersions(t, ctx, d); got != versionsBefore {
		t.Fatalf("catalog_versions = %q after a held base, was %q", got, versionsBefore)
	}

	badFile, badVersion := packBundle(t, signv1.Kind_KIND_SERVICES, map[string][]byte{"sources.json": []byte("this is not json")}, time.Hour, 0, offlineSigner(w.h))
	state, code = w.upload(e, badFile)
	if state != "failed" || code != "bad_file" {
		t.Fatalf("the refused bundle: upload row %s with %q, want failed with bad_file", state, code)
	}
	if row := w.bundleOf("services", badVersion); row.State != "failed" || row.ErrorCode != "bad_file" {
		t.Fatalf("the refused file's row is %+v, want failed with bad_file", row)
	}
	if again := w.bundleOf("services", fileVersion); again.State != "staged" {
		t.Fatalf("the held file's row after a refusal is %+v, want staged", again)
	}
	cls = classRow(t, ctx, st, "services")
	if cls.Failures != 1 || cls.LastError != "bad_file" || cls.State != "failing" || !sameVersion(cls.ActiveVersion, classBefore.ActiveVersion) {
		t.Fatalf("class row %+v after a refusal, want one failure with bad_file and the active version of %+v", cls, classBefore)
	}
	if revisions("accepted") != 1 || revisions("held") != 1 {
		t.Fatalf("base revisions after a refusal: %d accepted and %d held, want 1 and 1", revisions("accepted"), revisions("held"))
	}
	if got := catalogVersions(t, ctx, d); got != versionsBefore {
		t.Fatalf("catalog_versions = %q after a refusal, was %q", got, versionsBefore)
	}
}
