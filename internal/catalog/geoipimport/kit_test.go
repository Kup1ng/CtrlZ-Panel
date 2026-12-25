package geoipimport

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/geoip"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// The kit of the importer's tests: an in-memory Tx that holds the unique indexes of the real tables (one accepted and one held revision, one
// active row of a kind, a revision and its sha once) and rolls back a transaction that fails, a publisher that makes a bundle directory the
// way the engine does, and builders of fixture mmdb files and of the directory a fetch function writes.

var testNow = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

const licenceURL = "https://lic.example.org/LICENSE"

var licenceText = []byte("CC BY 4.0 licence text.\n")

func sum(b []byte) []byte    { h := sha256.Sum256(b); return h[:] }
func hexsum(b []byte) string { return hex.EncodeToString(sum(b)) }

func registryYAML(announced bool) string {
	ann := ""
	if announced {
		ann = "    announced: \"2026-12-01\"\n"
	}
	return fmt.Sprintf(`version: 1
defs: {}
sources:
  - id: dbip
    class: geoip
    urls:
      - https://g.example.org/dbip-city-lite-{yyyy-mm}.mmdb.gz
      - https://g.example.org/dbip-asn-lite-{yyyy-mm}.mmdb.gz
      - https://g.example.org/dbip-country-lite-{yyyy-mm}.mmdb.gz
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
%smodes: {}
`, licenceURL, hexsum(licenceText), ann)
}

func testRegistry(t *testing.T) *source.Registry {
	t.Helper()
	reg, err := source.Parse([]byte(registryYAML(true)))
	if err != nil {
		t.Fatalf("registry: %v", err)
	}
	return reg
}

// ---- fixture files ----

type net1 struct {
	cidr string
	rec  mmdbtype.DataType
}

func buildMMDB(t *testing.T, typ string, epoch time.Time, nets []net1) []byte {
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

func countryRec(c string) mmdbtype.DataType {
	return mmdbtype.Map{"country": mmdbtype.Map{"iso_code": mmdbtype.String(c)}}
}

func cityRec(city, c string) mmdbtype.DataType {
	return mmdbtype.Map{"city": mmdbtype.Map{"names": mmdbtype.Map{"en": mmdbtype.String(city)}}, "country": mmdbtype.Map{"iso_code": mmdbtype.String(c)}}
}

func asnRec(n uint32, org string) mmdbtype.DataType {
	return mmdbtype.Map{"autonomous_system_number": mmdbtype.Uint32(n), "autonomous_system_organization": mmdbtype.String(org)}
}

// spec says what a set of three files holds. The zero value is a good first set.
type spec struct {
	epoch                          time.Time
	irV4                           []string // Iranian IPv4 networks besides the known addresses
	irV6                           []string
	wrongKnown                     []netip.Addr // known addresses given a wrong country
	cityNets                       int          // extra City networks (node count)
	asns                           map[uint32]string
	extraASNs                      int // more numbers, each in a network of its own, for a file over the names limit
	cityType, asnType, countryType string
}

func (s spec) files(t *testing.T) (city, asn, country []byte) {
	t.Helper()
	if s.epoch.IsZero() {
		s.epoch = testNow.Add(-72 * time.Hour)
	}
	if s.irV4 == nil {
		s.irV4 = []string{"91.99.0.0/16"}
	}
	if s.irV6 == nil {
		s.irV6 = []string{"2a01:5ec0::/32"}
	}
	if s.asns == nil {
		s.asns = map[uint32]string{15169: "Google LLC", 44244: "Iran Cell Service"}
	}
	or := func(v, d string) string {
		if v == "" {
			return d
		}
		return v
	}
	var cn []net1
	for _, k := range geoip.Known() {
		c := k.Country
		if slices.Contains(s.wrongKnown, k.Addr) {
			c = "ZZ"
		}
		cn = append(cn, net1{netip.PrefixFrom(k.Addr, k.Addr.BitLen()).String(), countryRec(c)})
	}
	for _, p := range append(append([]string{}, s.irV4...), s.irV6...) {
		cn = append(cn, net1{p, countryRec("IR")})
	}
	cityNets := []net1{{"8.8.8.0/24", cityRec("Mountain View", "US")}, {"2a00:1450::/32", cityRec("Dublin", "IE")}}
	for i := 0; i < s.cityNets; i++ {
		cityNets = append(cityNets, net1{fmt.Sprintf("20.%d.%d.0/24", i/250+1, i%250), cityRec(fmt.Sprintf("Town %d", i), "US")})
	}
	var an []net1
	var nums []int
	for n := range s.asns {
		nums = append(nums, int(n))
	}
	sort.Ints(nums)
	for i, n := range nums {
		an = append(an, net1{fmt.Sprintf("30.%d.0.0/16", i+1), asnRec(uint32(n), s.asns[uint32(n)])})
	}
	for i := 0; i < s.extraASNs; i++ {
		an = append(an, net1{fmt.Sprintf("2c0f:%x:%x::/48", i>>16, i&0xffff), asnRec(uint32(1_000_000+i), "Org")})
	}
	return buildMMDB(t, or(s.cityType, "DBIP-City-Lite"), s.epoch, cityNets),
		buildMMDB(t, or(s.asnType, "DBIP-ASN-Lite"), s.epoch, an),
		buildMMDB(t, or(s.countryType, "DBIP-Country-Lite"), s.epoch, cn)
}

func gz(b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, _ = w.Write(b)
	_ = w.Close()
	return buf.Bytes()
}

// offer is one directory a fetch function would write: three published files and a licence.
type offer struct {
	city, asn, country []byte // the mmdb bytes; gzipped by write
	licence            []byte
	month              string
	result             fetcher.Result
	rawOverride        map[int][]byte // replaces the gzip file of an index (a corrupt file)
	badHash            bool           // the manifest names another hash for file 0
}

func offerOf(t *testing.T, s spec, month string) offer {
	c, a, k := s.files(t)
	return offer{city: c, asn: a, country: k, licence: licenceText, month: month, result: fetcher.ResultOK}
}

// write makes the directory and returns it with the digest the importer will give the revision.
func (o offer) write(t *testing.T, reg *source.Registry) string {
	t.Helper()
	dir := t.TempDir()
	src, _ := reg.Get("dbip")
	sd := filepath.Join(dir, src.Dir())
	if err := os.MkdirAll(sd, 0o755); err != nil {
		t.Fatal(err)
	}
	e := fetcher.Entry{ID: "dbip", Result: o.result, FetchedAt: testNow}
	if o.result == fetcher.ResultOK {
		lic := gz(o.licence)
		must(t, os.WriteFile(filepath.Join(sd, fetcher.LicenceFile), lic, 0o644))
		e.Licence = &fetcher.Blob{Name: fetcher.LicenceFile, SHA256: hexsum(lic), Size: int64(len(lic))}
		e.Month = o.month
		for i, raw := range [][]byte{o.city, o.asn, o.country} {
			g := gz(raw)
			if b, ok := o.rawOverride[i]; ok {
				g = b
			}
			name := fmt.Sprintf("%d.gz", i)
			must(t, os.WriteFile(filepath.Join(sd, name), g, 0o644))
			h := hexsum(g)
			if i == 0 && o.badHash {
				h = hexsum([]byte("other"))
			}
			e.Files = append(e.Files, fetcher.Blob{Name: name, SHA256: h, Size: int64(len(g))})
		}
	}
	m := fetcher.Manifest{Version: 1, Class: source.ClassGeoIP, Sources: []fetcher.Entry{e}}
	b, err := json.Marshal(m)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(dir, fetcher.ManifestName), b, 0o644))
	return dir
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// ---- in-memory Tx ----

type memState struct {
	sources map[string]store.CatalogSource
	revs    []store.CatalogRevision // oldest first
	rows    []store.GeoipVersion
	public  map[string]string
}

func (s *memState) clone() *memState {
	c := &memState{sources: map[string]store.CatalogSource{}, public: map[string]string{}}
	for k, v := range s.sources {
		c.sources[k] = v
	}
	for k, v := range s.public {
		c.public[k] = v
	}
	c.revs = append([]store.CatalogRevision(nil), s.revs...)
	c.rows = append([]store.GeoipVersion(nil), s.rows...)
	return c
}

type memDB struct {
	mu   sync.Mutex
	st   *memState
	fail func(op string) error // injected fault, by method name
	// readCommitted makes Do read the live committed state at every statement of the two reads sweepRows makes, as PostgreSQL's default
	// level does, and afterRead runs after CatalogRevisionsOf with the live state to change (a concurrent commit). Snapshot ignores
	// readCommitted: its reads stay on the state the transaction began with. With afterRead set a commit applies only the transaction's
	// row deletes to the live state, as a database would keep the concurrent commit.
	readCommitted bool
	afterRead     func()
}

func newMemDB() *memDB {
	return &memDB{st: &memState{sources: map[string]store.CatalogSource{}, public: map[string]string{}}}
}

func (d *memDB) Do(_ context.Context, fn func(Tx) error) error { return d.run(fn, d.readCommitted) }

// Snapshot is a transaction at one snapshot.
func (d *memDB) Snapshot(_ context.Context, fn func(Tx) error) error { return d.run(fn, false) }

func (d *memDB) run(fn func(Tx) error, rc bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	work := d.st.clone()
	tx := &memTx{d: d, s: work, rc: rc}
	if err := fn(tx); err != nil {
		return err
	}
	// PostgreSQL aborts a transaction at a unique violation, and a caller that swallowed the error cannot commit (SQLSTATE 25P02).
	if tx.aborted {
		return errors.New("current transaction is aborted, commands ignored until end of transaction block")
	}
	if d.afterRead != nil {
		gone := map[uuid.UUID]bool{}
		for _, id := range tx.deleted {
			gone[id] = true
		}
		rows := d.st.rows[:0:0]
		for _, r := range d.st.rows {
			if !gone[r.ID] {
				rows = append(rows, r)
			}
		}
		d.st.rows = rows
		return nil
	}
	d.st = work
	return nil
}

type memTx struct {
	d       *memDB
	s       *memState
	aborted bool
	rc      bool        // read committed: reads see the live state
	deleted []uuid.UUID // the rows this transaction deleted
}

func (x *memTx) inject(op string) error {
	if x.d.fail != nil {
		return x.d.fail(op)
	}
	return nil
}

func (x *memTx) CatalogSourceEnsure(id, class string) error {
	if _, ok := x.s.sources[id]; !ok {
		x.s.sources[id] = store.CatalogSource{ID: id, Class: class, Enabled: true, State: "ok"}
	}
	return nil
}
func (x *memTx) CatalogSourceGet(id string) (store.CatalogSource, bool, error) {
	s, ok := x.s.sources[id]
	return s, ok, nil
}
func (x *memTx) CatalogSourceChecked(id, state string, failures int32, lastError, _ *string, success bool, at *time.Time) error {
	s := x.s.sources[id]
	s.State, s.Failures, s.LastError = state, failures, lastError
	if success {
		t := testNow
		if at != nil {
			t = *at
		}
		s.LastSuccessAt = &t
	}
	x.s.sources[id] = s
	return nil
}
func (x *memTx) CatalogRevisionInsert(r store.CatalogRevisionNew) (uuid.UUID, error) {
	if err := x.inject("CatalogRevisionInsert"); err != nil {
		return uuid.Nil, err
	}
	for _, o := range x.s.revs {
		if o.SourceID == r.SourceID && bytes.Equal(o.SHA256, r.SHA256) {
			x.aborted = true
			return uuid.Nil, store.ErrConflict
		}
	}
	if err := x.unique(uuid.Nil, r.SourceID, r.State); err != nil {
		return uuid.Nil, err
	}
	rev := store.CatalogRevision{ID: uuid.New(), SourceID: r.SourceID, SHA256: r.SHA256, UpstreamVersion: r.UpstreamVersion, UpstreamTime: r.UpstreamTime, Bytes: r.Bytes,
		Counts: r.Counts, Origin: r.Origin, State: r.State, Reasons: r.Reasons, LicenceText: r.LicenceText, FetchedAt: testNow}
	x.s.revs = append(x.s.revs, rev)
	return rev.ID, nil
}

// unique is the pair of partial unique indexes of catalog_revisions.
func (x *memTx) unique(self uuid.UUID, source, state string) error {
	if state != "accepted" && state != "held" {
		return nil
	}
	for _, o := range x.s.revs {
		if o.ID != self && o.SourceID == source && o.State == state {
			x.aborted = true
			return store.ErrConflict
		}
	}
	return nil
}
func (x *memTx) CatalogRevisionGet(id uuid.UUID) (store.CatalogRevision, bool, error) {
	for _, r := range x.s.revs {
		if r.ID == id {
			return r, true, nil
		}
	}
	return store.CatalogRevision{}, false, nil
}
func (x *memTx) CatalogRevisionsOf(source string, limit int) ([]store.CatalogRevision, error) {
	if x.rc {
		x.s.revs = append([]store.CatalogRevision(nil), x.d.st.revs...)
	}
	defer func() {
		if x.d.afterRead != nil {
			x.d.afterRead()
		}
	}()
	var out []store.CatalogRevision
	for i := len(x.s.revs) - 1; i >= 0 && len(out) < limit; i-- {
		if x.s.revs[i].SourceID == source {
			out = append(out, x.s.revs[i])
		}
	}
	return out, nil
}
func (x *memTx) CatalogRevisionSetState(id uuid.UUID, state string, _ []string, by uuid.UUID) (bool, error) {
	for i := range x.s.revs {
		if x.s.revs[i].ID != id {
			continue
		}
		if err := x.unique(id, x.s.revs[i].SourceID, state); err != nil {
			return false, err
		}
		x.s.revs[i].State = state
		if by != uuid.Nil {
			x.s.revs[i].DecidedBy = by
		}
		if state == "rejected" {
			x.s.revs[i].LicenceText = nil
		}
		return true, nil
	}
	return false, nil
}
func (x *memTx) CatalogPublicSourceSet(id, v string) error { x.s.public[id] = v; return nil }
func (x *memTx) GeoipVersionAdd(kind, version string, sha []byte, rev uuid.UUID, epoch *time.Time) (uuid.UUID, error) {
	if err := x.inject("GeoipVersionAdd"); err != nil {
		return uuid.Nil, err
	}
	id := uuid.New()
	x.s.rows = append(x.s.rows, store.GeoipVersion{ID: id, Kind: kind, Version: version, SHA256: sha, RevisionID: rev, BuildEpoch: epoch})
	return id, nil
}
func (x *memTx) GeoipVersionActivate(id uuid.UUID, kind string) (bool, error) {
	if err := x.inject("GeoipVersionActivate:" + kind); err != nil {
		return false, err
	}
	found := false
	for _, r := range x.s.rows {
		if r.ID == id && r.Kind == kind {
			found = true
		}
	}
	if !found {
		return false, nil
	}
	for i := range x.s.rows {
		if x.s.rows[i].Kind == kind {
			x.s.rows[i].Active = x.s.rows[i].ID == id
		}
	}
	return true, nil
}
func (x *memTx) GeoipVersionsActive() ([]store.GeoipVersion, error) {
	var out []store.GeoipVersion
	for _, r := range x.s.rows {
		if r.Active {
			out = append(out, r)
		}
	}
	return out, nil
}
func (x *memTx) GeoipVersionsOfRevision(rev uuid.UUID) ([]store.GeoipVersion, error) {
	var out []store.GeoipVersion
	for _, r := range x.s.rows {
		if r.RevisionID == rev {
			out = append(out, r)
		}
	}
	return out, nil
}
func (x *memTx) GeoipVersionList() ([]store.GeoipVersion, error) {
	if x.rc {
		x.s.rows = append([]store.GeoipVersion(nil), x.d.st.rows...)
	}
	return append([]store.GeoipVersion(nil), x.s.rows...), nil
}
func (x *memTx) GeoipVersionDelete(id uuid.UUID) (bool, error) {
	for i, r := range x.s.rows {
		if r.ID == id {
			if r.Active {
				return false, nil
			}
			x.s.rows = append(x.s.rows[:i], x.s.rows[i+1:]...)
			x.deleted = append(x.deleted, id)
			return true, nil
		}
	}
	return false, nil
}

// ---- publisher ----

// fakePub makes a bundle directory from what it is given, as the engine does, and remembers each call.
type fakePub struct {
	mu      sync.Mutex
	base    string
	calls   []pubCall
	version uint64
	err     error
}

type pubCall struct {
	kind     updates.Kind
	files    []string // names in the directory, sorted
	country  string   // hash of country.mmdb
	asn      string
	manifest *updates.Manifest
	version  uint64
}

func (p *fakePub) Publish(_ context.Context, kind updates.Kind, dir string, m *updates.Manifest) (uint64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil {
		return 0, p.err
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	c := pubCall{kind: kind, manifest: m}
	for _, e := range ents {
		c.files = append(c.files, e.Name())
	}
	sort.Strings(c.files)
	p.version++
	c.version = p.version
	out := filepath.Join(p.base, fmt.Sprint(p.version))
	if err := os.MkdirAll(out, 0o755); err != nil {
		return 0, err
	}
	for _, n := range c.files {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			return 0, err
		}
		if err := os.WriteFile(filepath.Join(out, n), b, 0o644); err != nil {
			return 0, err
		}
		switch n {
		case "country.mmdb":
			c.country = hexsum(b)
		case "asn.mmdb":
			c.asn = hexsum(b)
		}
	}
	p.calls = append(p.calls, c)
	return p.version, nil
}

func (p *fakePub) ActiveGeoip(context.Context) (ActiveBundle, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.version == 0 {
		return ActiveBundle{}, false, nil
	}
	return ActiveBundle{Version: p.version, Dir: filepath.Join(p.base, fmt.Sprint(p.version))}, true, nil
}

func (p *fakePub) count() int { p.mu.Lock(); defer p.mu.Unlock(); return len(p.calls) }

// ---- the harness ----

type harness struct {
	t   *testing.T
	reg *source.Registry
	db  *memDB
	dir string // the geoip directory
	pub *fakePub
	imp *Importer
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, reg: testRegistry(t), db: newMemDB(), dir: t.TempDir(), pub: &fakePub{base: t.TempDir()}}
	h.imp = h.newImporter(h.pub)
	return h
}

func (h *harness) newImporter(pub updates.Publisher) *Importer {
	var pd Published
	if p, ok := pub.(*fakePub); ok {
		pd = p
	}
	imp, err := New(Config{Registry: h.reg, DB: h.db, Dir: h.dir, Publisher: pub, Published: pd, Now: func() time.Time { return testNow }})
	if err != nil {
		h.t.Fatal(err)
	}
	return imp
}

// online imports an offer as the online path does: no manifest.
func (h *harness) online(o offer) updates.Result {
	h.t.Helper()
	r, err := h.imp.Import(context.Background(), os.DirFS(h.write(o)), nil, updates.OriginOnline)
	if err != nil {
		h.t.Fatalf("import: %v", err)
	}
	return r
}

func (h *harness) write(o offer) string { return o.write(h.t, h.reg) }

func (h *harness) bundle(o offer) (updates.Result, error) {
	return h.imp.Import(context.Background(), os.DirFS(h.write(o)), &updates.Manifest{Version: 7, CreatedAt: testNow.Add(-time.Hour).Unix()}, updates.OriginUpload)
}

func (h *harness) state() *memState { return h.db.st }

func (h *harness) revs() []store.CatalogRevision { return h.db.st.revs }

func (h *harness) revByState(state string) *store.CatalogRevision {
	for i := len(h.db.st.revs) - 1; i >= 0; i-- {
		if h.db.st.revs[i].State == state {
			return &h.db.st.revs[i]
		}
	}
	return nil
}

func (h *harness) activeRows() map[string]store.GeoipVersion {
	m := map[string]store.GeoipVersion{}
	for _, r := range h.db.st.rows {
		if r.Active {
			m[r.Kind] = r
		}
	}
	return m
}

func (h *harness) listing() []string {
	ents, err := os.ReadDir(h.dir)
	must(h.t, err)
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

func (h *harness) has(name string) bool {
	_, err := os.Stat(filepath.Join(h.dir, name))
	return err == nil
}

func wantActivated(t *testing.T, r updates.Result) uint64 {
	t.Helper()
	if r.Outcome() != updates.OutcomeActivated || r.Version() == 0 {
		t.Fatalf("result = %v %d %q %q, want activated", r.Outcome(), r.Version(), r.Reason(), r.Code())
	}
	return r.Version()
}

func wantHeld(t *testing.T, r updates.Result, reasons string) {
	t.Helper()
	if r.Outcome() != updates.OutcomeHeld || r.Reason() != reasons {
		t.Fatalf("result = %v %q %q, want held %q", r.Outcome(), r.Reason(), r.Code(), reasons)
	}
}

func wantFailed(t *testing.T, r updates.Result, code updates.Code) {
	t.Helper()
	if r.Outcome() != updates.OutcomeFailed || r.Code() != code {
		t.Fatalf("result = %v %q %q, want failed %q", r.Outcome(), r.Reason(), r.Code(), code)
	}
}

func wantUnchanged(t *testing.T, r updates.Result) {
	t.Helper()
	if r.Outcome() != updates.OutcomeUnchanged {
		t.Fatalf("result = %v %q %q, want unchanged", r.Outcome(), r.Reason(), r.Code())
	}
}

var errBoom = errors.New("boom")

func joinNames(n []string) string { return strings.Join(n, ",") }

func storeSource(enabled bool) store.CatalogSource {
	return store.CatalogSource{ID: "dbip", Class: "geoip", Enabled: enabled, State: "ok"}
}
