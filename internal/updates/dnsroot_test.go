package updates_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
	"github.com/Kup1ng/CtrlZ-Shared/rootzone"

	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// The root zone of p6-ops 8.2 on the panel. The zones here are signed with miekg/dns's own signer and not with the code under test, so a
// mistake in the check cannot hide in the zone it is held against. The shared module's own zone maker is internal to that module.

const rootURL = "https://www.internic.net/domain/root.zone"

type zoneKey struct {
	rr   *dns.DNSKEY
	priv ed25519.PrivateKey
}

func newZoneKey(flags uint16, seed byte) *zoneKey {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 172800},
		Flags: flags, Protocol: 3, Algorithm: dns.ED25519, PublicKey: base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))}
	return &zoneKey{rr: k, priv: priv}
}

func mustRR(t *testing.T, s string) dns.RR {
	t.Helper()
	r, err := dns.NewRR(s)
	if err != nil {
		t.Fatalf("%q: %v", s, err)
	}
	return r
}

func signSet(t *testing.T, k *zoneKey, incep, expir time.Time, set ...dns.RR) dns.RR {
	t.Helper()
	sig := &dns.RRSIG{Algorithm: dns.ED25519, Inception: uint32(incep.Unix()), Expiration: uint32(expir.Unix()), KeyTag: k.rr.KeyTag(), SignerName: "."}
	sig.Hdr.Ttl = set[0].Header().Ttl
	if err := sig.Sign(k.priv, set); err != nil {
		t.Fatal(err)
	}
	return sig
}

// testRoot is a root zone and the anchor that proves it. seed picks the keys, so two zones with different seeds have different anchors.
type testRoot struct {
	text   []byte
	anchor []rootzone.Anchor
}

// buildRoot makes a zone with a serial and signatures from incep to expir. glue is the address of the first name server: a copy of a zone
// with another glue and the same ZONEMD is a zone whose unsigned glue was changed, which only the digest catches.
func buildRoot(t *testing.T, seed byte, serial uint32, incep, expir time.Time, glue string) testRoot {
	t.Helper()
	ksk, zsk := newZoneKey(257, seed), newZoneKey(256, seed+100)
	soa := mustRR(t, fmt.Sprintf(". 86400 IN SOA a.root-servers.test. nstld.test. %d 1800 900 604800 86400", serial))
	ns := []dns.RR{mustRR(t, ". 518400 IN NS a.root-servers.test."), mustRR(t, ". 518400 IN NS b.root-servers.test.")}
	keys := []dns.RR{ksk.rr, zsk.rr}
	g := []dns.RR{mustRR(t, "a.root-servers.test. 518400 IN A "+glue), mustRR(t, "b.root-servers.test. 518400 IN A 198.51.100.2")}
	zm := mustRR(t, fmt.Sprintf(". 86400 IN ZONEMD %d 1 1 %s", serial, strings.Repeat("00", 48)))
	body := []dns.RR{soa}
	body = append(body, ns...)
	body = append(body, keys...)
	body = append(body, g...)
	body = append(body, signSet(t, ksk, incep, expir, keys...), signSet(t, zsk, incep, expir, soa), signSet(t, zsk, incep, expir, ns...), zm)
	_, digest, err := rootzone.Digest([]byte(renderRRs(body)), ".")
	if err != nil {
		t.Fatal(err)
	}
	zm.(*dns.ZONEMD).Digest = digest
	body = append(body, signSet(t, zsk, incep, expir, zm))
	anchors, err := rootzone.ParseAnchors([]byte(ksk.rr.ToDS(dns.SHA256).String() + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return testRoot{text: []byte(renderRRs(body)), anchor: anchors}
}

func renderRRs(rrs []dns.RR) string {
	var b strings.Builder
	for _, r := range rrs {
		b.WriteString(r.String())
		b.WriteByte('\n')
	}
	return b.String()
}

// rootAt is a zone valid around the kit's clock: it began 20 days before and ends 20 days after.
func rootAt(t *testing.T, serial uint32) testRoot {
	return buildRoot(t, 1, serial, epoch.Add(-20*24*time.Hour), epoch.Add(20*24*time.Hour), "198.51.100.1")
}

func rootKit(t *testing.T, z testRoot, g *fakeGetter, mutate func(*updates.Config)) *kit {
	t.Helper()
	return newKit(t, func(c *updates.Config) {
		c.RootAnchors = z.anchor
		if g != nil { // a typed nil in the interface would be a source that panics
			c.Root = g
		}
		if mutate != nil {
			mutate(c)
		}
	})
}

func activeRoot(t *testing.T, k *kit) (v uint64, tag string) {
	t.Helper()
	for _, b := range k.db.bundlesOf("dnsroot") {
		if b.State == "active" {
			return uint64(b.Version), b.Tag
		}
	}
	t.Fatal("no active dnsroot row")
	return 0, ""
}

func TestRootFetchProvesPublishesAndTagsTheSerial(t *testing.T) {
	z := rootAt(t, 2026120400)
	g := &fakeGetter{bodies: map[string][]byte{rootURL: z.text}}
	k := rootKit(t, z, g, nil)
	k.tick() // a class that never had a try is due
	if len(g.got) != 1 || g.got[0] != rootURL {
		t.Fatalf("fetched %v", g.got)
	}
	v, tag := activeRoot(t, k)
	b, _ := k.db.bundle("dnsroot", int64(v))
	if tag != "2026120400" || b.Signer != "panel" || b.Origin != "built" {
		t.Fatalf("row %+v", b)
	}
	if st := k.db.class("dnsroot"); st.State != "ok" || st.ActiveVersion == nil || uint64(*st.ActiveVersion) != v || st.LastError != "" {
		t.Fatalf("class row %+v", st)
	}
	// The online version is the digits of the clock the Date rule proved.
	if v != manifest.VersionNumber(epoch.Unix()) {
		t.Fatalf("version %d", v)
	}
	dir := filepath.Join(k.bundles, "dnsroot", strconv.FormatUint(v, 10))
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	env, err := trust.DecodeEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.VerifyManifest(env, k.root, signv1.Kind_KIND_DNSROOT, epoch.Unix())
	if err != nil || m.Tag != "2026120400" || len(m.Files) != 1 || m.Files[0].Path != "root.zone" {
		t.Fatalf("manifest %+v: %v", m, err)
	}
	if err := manifest.CheckNodeFiles(m); err != nil {
		t.Fatal(err)
	}
	// What nodes get is the rewrite of what was proven: it proves again to the same serial, and a node's check (no date rule) takes it.
	out, err := os.ReadFile(filepath.Join(dir, "root.zone"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := rootzone.Check(out, rootzone.Options{Anchors: z.anchor, Now: epoch, Dates: true, HaveSerial: true, Serial: 2026120300})
	if err != nil || res.Serial != 2026120400 {
		t.Fatalf("published zone: %v", err)
	}
	if !k.stagingEmpty() {
		t.Fatal("staging left behind")
	}
}

func TestRootFetchRefusesWhatDoesNotProve(t *testing.T) {
	good := rootAt(t, 2026120400)
	other := buildRoot(t, 9, 2026120400, epoch.Add(-20*24*time.Hour), epoch.Add(20*24*time.Hour), "198.51.100.1")
	glue := rootAt(t, 2026120400)
	glue.text = bytes.Replace(glue.text, []byte("198.51.100.1"), []byte("203.0.113.66"), 1)
	tamper := rootAt(t, 2026120400)
	tamper.text = append(tamper.text, []byte(".\t86400\tIN\tTXT\t\"x\"\n")...)
	dirs := rootAt(t, 2026120400)
	dirs.text = append([]byte("$INCLUDE /etc/passwd\n"), dirs.text...)
	cases := []struct {
		name string
		body []byte
		want string
	}{
		{"signed by a key no anchor vouches for", other.text, "zone_invalid"},
		{"glue changed under a valid ZONEMD record", glue.text, "zone_invalid"},
		{"a record added", tamper.text, "zone_invalid"},
		{"a directive", dirs.text, "zone_invalid"},
		{"empty", nil, "zone_invalid"},
		{"truncated", good.text[:len(good.text)/2], "zone_invalid"},
		{"garbage", []byte("not a zone"), "zone_invalid"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			k := rootKit(t, good, &fakeGetter{bodies: map[string][]byte{rootURL: c.body}}, nil)
			id := k.request("fetch", "", "dnsroot", 0)
			k.tick()
			if k.result(id) != c.want {
				t.Fatalf("result %q", k.result(id))
			}
			if st := k.db.class("dnsroot"); st.LastError != c.want || st.Failures != 1 || st.ActiveVersion != nil {
				t.Fatalf("class row %+v, want error %s and nothing active", st, c.want)
			}
			if n := len(k.db.bundlesOf("dnsroot")); n != 0 {
				t.Fatalf("%d rows published for a zone that does not prove", n)
			}
			if !k.stagingEmpty() {
				t.Fatal("staging left behind")
			}
		})
	}
}

func TestRootFetchHoldsTheSignaturesToTheClock(t *testing.T) {
	// A zone whose signatures end in a day is a stale source: the date rule of 8.2 is on for a fetched zone and off for an uploaded one.
	z := buildRoot(t, 1, 2026120400, epoch.Add(-20*24*time.Hour), epoch.Add(24*time.Hour), "198.51.100.1")
	k := rootKit(t, z, &fakeGetter{bodies: map[string][]byte{rootURL: z.text}}, nil)
	k.request("fetch", "", "dnsroot", 0)
	k.tick()
	if st := k.db.class("dnsroot"); st.LastError != "not_fresh" || len(k.db.bundlesOf("dnsroot")) != 0 {
		t.Fatalf("class row %+v", st)
	}
	// Two days and an hour ahead of the end is good.
	z2 := buildRoot(t, 1, 2026120400, epoch.Add(-20*24*time.Hour), epoch.Add(49*time.Hour), "198.51.100.1")
	k2 := rootKit(t, z2, &fakeGetter{bodies: map[string][]byte{rootURL: z2.text}}, nil)
	k2.request("fetch", "", "dnsroot", 0)
	k2.tick()
	if len(k2.db.bundlesOf("dnsroot")) != 1 {
		t.Fatalf("a zone with 49 hours left was refused: %+v", k2.db.class("dnsroot"))
	}
}

func TestRootSerialRules(t *testing.T) {
	z1, z2, zOld := rootAt(t, 2026120400), rootAt(t, 2026120401), rootAt(t, 2026120300)
	g := &fakeGetter{bodies: map[string][]byte{rootURL: z1.text}}
	// All the zones share keys (seed 1), so one anchor proves them.
	k := rootKit(t, z1, g, nil)
	fetch := func() {
		k.request("fetch", "", "dnsroot", 0)
		k.tick()
	}
	fetch()
	v1, _ := activeRoot(t, k)

	// The same zone again changes nothing: no row, no new version, and the class is a success that names the version it holds.
	k.clock.Add(time.Minute)
	fetch()
	if rows := k.db.bundlesOf("dnsroot"); len(rows) != 1 {
		t.Fatalf("%d rows after the same serial", len(rows))
	}
	if st := k.db.class("dnsroot"); st.ActiveVersion == nil || uint64(*st.ActiveVersion) != v1 || st.LastError != "" {
		t.Fatalf("class row %+v", st)
	}

	// A lower serial is a replay: refused, the active zone stays, the class says not_fresh.
	g.bodies[rootURL] = zOld.text
	k.clock.Add(time.Minute)
	fetch()
	if st := k.db.class("dnsroot"); st.LastError != "not_fresh" || st.Failures != 1 {
		t.Fatalf("class row %+v", st)
	}
	if v, tag := activeRoot(t, k); v != v1 || tag != "2026120400" || len(k.db.bundlesOf("dnsroot")) != 1 {
		t.Fatalf("active %d %s", v, tag)
	}

	// A higher serial is published and the old row is the previous one.
	g.bodies[rootURL] = z2.text
	k.clock.Add(time.Minute)
	fetch()
	v2, tag := activeRoot(t, k)
	if v2 <= v1 || tag != "2026120401" {
		t.Fatalf("version %d tag %s after %d", v2, tag, v1)
	}
	if b, _ := k.db.bundle("dnsroot", int64(v1)); b.State != "previous" {
		t.Fatalf("old row %q", b.State)
	}
	if st := k.db.class("dnsroot"); st.LastError != "" || st.Failures != 0 {
		t.Fatalf("class row %+v: a success clears the failure", st)
	}
}

func TestRootOversizeAndUnreachableAreTheFetchersCodes(t *testing.T) {
	z := rootAt(t, 2026120400)
	for name, c := range map[string]struct {
		g    *fakeGetter
		want string
	}{
		"unreachable": {&fakeGetter{errs: map[string]error{rootURL: &fetch.Error{Code: fetch.CodeUnreachable}}}, "unreachable"},
		"clock wrong": {&fakeGetter{errs: map[string]error{rootURL: &fetch.Error{Code: fetch.CodeClockWrong}}}, "clock_wrong"},
		"too large":   {&fakeGetter{bodies: map[string][]byte{rootURL: make([]byte, rootzone.MaxBytes+1)}}, "too_large"},
	} {
		t.Run(name, func(t *testing.T) {
			k := rootKit(t, z, c.g, nil)
			k.request("fetch", "", "dnsroot", 0)
			k.tick()
			if st := k.db.class("dnsroot"); st.LastError != c.want || len(k.db.bundlesOf("dnsroot")) != 0 {
				t.Fatalf("class row %+v", st)
			}
			if !k.stagingEmpty() {
				t.Fatal("staging left behind")
			}
		})
	}
}

// The request must carry the cap of the node's own check, so nothing larger than a zone Check accepts is ever written.
func TestRootFetchAsksForTheCapOfCheck(t *testing.T) {
	z := rootAt(t, 2026120400)
	var got fetch.Request
	k := rootKit(t, z, nil, func(c *updates.Config) { c.Root = getterFunc(func(_ context.Context, r fetch.Request) { got = r }) })
	k.request("fetch", "", "dnsroot", 0)
	k.tick()
	if got.URL != rootURL || got.MaxBytes != rootzone.MaxBytes || got.ETag != "" {
		t.Fatalf("request %+v", got)
	}
}

func TestAnUploadedRootZoneIsProvenButNotHeldToTheClock(t *testing.T) {
	// Signatures that ended 100 days ago: a cut's offline file. The fetch would refuse it (date rule); the upload takes it.
	old := buildRoot(t, 1, 2026090100, epoch.Add(-200*24*time.Hour), epoch.Add(-100*24*time.Hour), "198.51.100.1")
	k := rootKit(t, old, nil, nil)
	k.put(k.archive(signv1.Kind_KIND_DNSROOT, 7, map[string]string{"root.zone": string(old.text)}, 4))
	k.tick()
	v, tag := activeRoot(t, k)
	b, _ := k.db.bundle("dnsroot", int64(v))
	if tag != "2026090100" || b.Signer != "panel" || b.Origin != "built" {
		t.Fatalf("row %+v", b)
	}
	// The upload's own row is the file as it came; Publish wrote the panel-signed one above it (4.3: the highest plus 1).
	if v != 8 {
		t.Fatalf("version %d, want the highest plus one (8)", v)
	}
	if st := k.db.class("dnsroot"); st.ActiveVersion == nil || uint64(*st.ActiveVersion) != v {
		t.Fatalf("class row %+v", st)
	}
	// An older zone uploaded after it is refused by the serial rule.
	older := buildRoot(t, 1, 2026080100, epoch.Add(-300*24*time.Hour), epoch.Add(-200*24*time.Hour), "198.51.100.1")
	k.put(k.archive(signv1.Kind_KIND_DNSROOT, 9, map[string]string{"root.zone": string(older.text)}, 4))
	k.tick()
	if v2, _ := activeRoot(t, k); v2 != v {
		t.Fatalf("an older zone replaced the active one: %d", v2)
	}
	if st := k.db.class("dnsroot"); st.LastError != "not_fresh" {
		t.Fatalf("class row %+v", st)
	}
}

func TestAnUploadedBundleWithAForgedZoneIsRefused(t *testing.T) {
	z := rootAt(t, 2026120400)
	forged := rootAt(t, 2026120400)
	forged.text = bytes.Replace(forged.text, []byte("198.51.100.1"), []byte("203.0.113.66"), 1)
	k := rootKit(t, z, nil, nil)
	// The catalog_offline signature is good: the file is ours, the zone in it is not proven.
	k.put(k.archive(signv1.Kind_KIND_DNSROOT, 3, map[string]string{"root.zone": string(forged.text)}, 4))
	k.tick()
	if len(k.db.bundlesOf("dnsroot")) != 1 || k.db.bundlesOf("dnsroot")[0].State != "failed" {
		t.Fatalf("rows %+v", k.db.bundlesOf("dnsroot"))
	}
	if st := k.db.class("dnsroot"); st.LastError != "zone_invalid" {
		t.Fatalf("class row %+v", st)
	}
}

func TestActiveRootZoneIsSignedAgainOnlyWhileItStillProves(t *testing.T) {
	z := rootAt(t, 2026120400)
	g := &fakeGetter{bodies: map[string][]byte{rootURL: z.text}}
	k := rootKit(t, z, g, nil)
	k.request("fetch", "", "dnsroot", 0)
	k.tick()
	v1, _ := activeRoot(t, k)
	dir := filepath.Join(k.bundles, "dnsroot", strconv.FormatUint(v1, 10), "root.zone")

	// A file of the active row that no longer proves is never given a new signature, even when the manifest is due.
	good, err := os.ReadFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, bytes.Replace(good, []byte("198.51.100.1"), []byte("203.0.113.66"), 1), 0o644); err != nil {
		t.Fatal(err)
	}
	g.bodies = nil // the clock below would make the class due; keep it from fetching
	k.clock.Add(46 * 24 * time.Hour)
	k.tick()
	if n := len(k.db.bundlesOf("dnsroot")); n != 1 {
		t.Fatalf("%d rows: a zone that does not prove was signed again", n)
	}

	// Restored, it is signed again under the highest plus 1 with the same tag, though its signatures are old (no date rule: a cut).
	if err := os.WriteFile(dir, good, 0o644); err != nil {
		t.Fatal(err)
	}
	k.clock.Add(61 * time.Minute)
	k.tick()
	rows := k.db.bundlesOf("dnsroot")
	if len(rows) != 2 || rows[1].Version != int64(v1)+1 || rows[1].State != "active" || rows[1].Tag != "2026120400" {
		t.Fatalf("rows %+v", rows)
	}
}

func TestNoCatalogKeyIsAFailureOfTheClassAndPublishesNothing(t *testing.T) {
	z := rootAt(t, 2026120400)
	k := rootKit(t, z, &fakeGetter{bodies: map[string][]byte{rootURL: z.text}}, func(c *updates.Config) { c.CatalogKeyFile = "" })
	k.request("fetch", "", "dnsroot", 0)
	k.tick()
	if st := k.db.class("dnsroot"); st.LastError != "import_failed" || len(k.db.bundlesOf("dnsroot")) != 0 {
		t.Fatalf("class row %+v: a worker that cannot sign must say so on the class", st)
	}
	if !k.stagingEmpty() {
		t.Fatal("staging left behind")
	}
}

func TestRootAnchorsAndAnotherOwnerOfTheClassAreRefused(t *testing.T) {
	z := rootAt(t, 2026120400)
	k := newKit(t, nil)
	base := updates.Config{DB: k.db, BundlesDir: k.bundles, InboxDir: k.inbox, TrustDir: k.trust, RootAnchors: z.anchor}
	for name, mut := range map[string]func(*updates.Config){
		"an importer": func(c *updates.Config) {
			c.Importers = []updates.Importer{&recImporter{kind: signv1.Kind_KIND_DNSROOT}}
		},
		"a fetch function": func(c *updates.Config) {
			c.Importers = nil
			c.Fetchers = map[updates.Class]updates.FetchFunc{updates.ClassDNSRoot: func(context.Context, fetch.Getter, string) error { return nil }}
		},
		"a re-signing check": func(c *updates.Config) {
			c.Resign = map[updates.Kind]updates.ResignCheck{signv1.Kind_KIND_DNSROOT: func(context.Context, updates.Kind, string) error { return nil }}
		},
	} {
		cfg := base
		mut(&cfg)
		if _, err := updates.New(cfg); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := updates.New(base); err != nil {
		t.Fatal(err)
	}
}

// Without anchors the class is what it was: files stage and the class says no_importer.
func TestWithoutAnchorsTheRootClassHasNoImporter(t *testing.T) {
	z := rootAt(t, 2026120400)
	k := newKit(t, nil)
	k.put(k.archive(signv1.Kind_KIND_DNSROOT, 3, map[string]string{"root.zone": string(z.text)}, 4))
	k.tick()
	if st := k.db.class("dnsroot"); st.AvailableNote != "no_importer" {
		t.Fatalf("class row %+v", st)
	}
}

// getterFunc is a Getter that records the request and writes nothing.
type getterFunc func(context.Context, fetch.Request)

func (f getterFunc) Get(ctx context.Context, r fetch.Request, _ io.Writer) (fetch.Response, error) {
	f(ctx, r)
	return fetch.Response{Status: 200}, nil
}

// An upload whose signing cannot happen because of the panel (no catalog key, a root.json that cannot be read) is not a verdict on the
// file: it stays in the inbox, no row says failed, and once the panel can sign the same file imports (O8b-r1-4).
func TestAnUploadIsKeptWhenThePanelCannotSignAndImportsOnceItCan(t *testing.T) {
	z := rootAt(t, 2026120400)
	for name, c := range map[string]struct {
		break_ func(k *kit) (restore func())
	}{
		"no catalog key": {func(k *kit) func() {
			k.build(func(c *updates.Config) { c.RootAnchors = z.anchor; c.CatalogKeyFile = "" })
			return func() { k.build(func(c *updates.Config) { c.RootAnchors = z.anchor }) }
		}},
		// The key the panel holds is one no grant of the root names: the second ErrRootOfTrust site, at SignManifest in Publish.
		"catalog key the root does not name": {func(k *kit) func() {
			orig, err := os.ReadFile(k.keyFile)
			if err != nil {
				t.Fatal(err)
			}
			other, err := os.ReadFile(newKit(t, nil).keyFile)
			if err != nil {
				t.Fatal(err)
			}
			k.write(k.keyFile, other)
			return func() { k.write(k.keyFile, orig) }
		}},
		"root.json unreadable": {func(k *kit) func() {
			path := filepath.Join(k.trust, "root.json")
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			return func() { k.write(path, raw) }
		}},
	} {
		t.Run(name, func(t *testing.T) {
			k := rootKit(t, z, nil, nil)
			restore := c.break_(k)
			file := k.put(k.archive(signv1.Kind_KIND_DNSROOT, 3, map[string]string{"root.zone": string(z.text)}, 4))
			if err := k.eng.Tick(context.Background()); err == nil {
				t.Fatal("the pass hid that the panel cannot sign")
			}
			if rows := k.db.bundlesOf("dnsroot"); len(rows) != 0 {
				t.Fatalf("the file left rows behind: %+v", rows)
			}
			if st := k.db.class("dnsroot"); st.LastError != "" {
				t.Fatalf("the class was failed for the panel's own fault: %+v", st)
			}
			if !slicesHas(k.inboxNames(), file) {
				t.Fatal("the file left the inbox")
			}
			if !k.stagingEmpty() {
				t.Fatal("staging left behind")
			}
			restore()
			k.tick()
			if _, tag := activeRoot(t, k); tag != "2026120400" {
				t.Fatalf("tag %q", tag)
			}
		})
	}
}

func slicesHas(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// A zone of the serial the panel holds, offered as an upload, publishes nothing new and leaves the held version active (6.4).
func TestAnUploadOfTheHeldSerialPublishesNothingNew(t *testing.T) {
	z := rootAt(t, 2026120400)
	k := rootKit(t, z, nil, nil)
	k.put(k.archive(signv1.Kind_KIND_DNSROOT, 3, map[string]string{"root.zone": string(z.text)}, 4))
	k.tick()
	v, _ := activeRoot(t, k)
	before := len(k.db.bundlesOf("dnsroot"))
	k.put(k.archive(signv1.Kind_KIND_DNSROOT, 20, map[string]string{"root.zone": string(z.text)}, 4))
	k.tick()
	if v2, _ := activeRoot(t, k); v2 != v {
		t.Fatalf("active version %d, held %d", v2, v)
	}
	for _, b := range k.db.bundlesOf("dnsroot") {
		if b.Origin == "built" && uint64(b.Version) != v {
			t.Fatalf("a second panel-signed version: %+v", b)
		}
	}
	if n := len(k.db.bundlesOf("dnsroot")); n != before+1 {
		t.Fatalf("%d rows, want the upload's own row and nothing else (had %d)", n, before)
	}
	if st := k.db.class("dnsroot"); st.LastError != "" || st.ActiveVersion == nil || uint64(*st.ActiveVersion) != v {
		t.Fatalf("class row %+v", st)
	}
}

// Refused uploads leave failed rows above the active one; however many there are, the serial rule still holds (O8b-r1-2, r1-5).
func TestTheSerialRuleSurvivesManyFailedRowsAboveTheActiveOne(t *testing.T) {
	z := rootAt(t, 2026120400)
	forged := rootAt(t, 2026120400)
	forged.text = bytes.Replace(forged.text, []byte("198.51.100.1"), []byte("203.0.113.66"), 1)
	k := rootKit(t, z, nil, nil)
	k.put(k.archive(signv1.Kind_KIND_DNSROOT, 3, map[string]string{"root.zone": string(z.text)}, 4))
	k.tick()
	v, _ := activeRoot(t, k)
	for i := uint64(0); i < 12; i++ {
		k.put(k.archive(signv1.Kind_KIND_DNSROOT, 100+i, map[string]string{"root.zone": string(forged.text)}, 4))
		k.tick()
	}
	older := buildRoot(t, 1, 2026080100, epoch.Add(-300*24*time.Hour), epoch.Add(-200*24*time.Hour), "198.51.100.1")
	k.put(k.archive(signv1.Kind_KIND_DNSROOT, 200, map[string]string{"root.zone": string(older.text)}, 4))
	k.tick()
	if v2, tag := activeRoot(t, k); v2 != v || tag != "2026120400" {
		t.Fatalf("an older zone replaced the active one: v%d tag %s", v2, tag)
	}
	if st := k.db.class("dnsroot"); st.LastError != "not_fresh" {
		t.Fatalf("class row %+v", st)
	}
}

// An active row whose tag is no serial fails closed: no zone, an older one least of all, replaces it. The fault is the panel's state and
// not the file, so an uploaded file stays in the inbox and no row or class says failed; once the row is repaired the same file imports
// (O8b-r1-5, r2-4).
func TestAnActiveRootRowWithNoSerialKeepsTheUploadAndRefusesTheImport(t *testing.T) {
	z := rootAt(t, 2026120400)
	newer := rootAt(t, 2026120500)
	k := rootKit(t, z, nil, nil)
	k.put(k.archive(signv1.Kind_KIND_DNSROOT, 3, map[string]string{"root.zone": string(z.text)}, 4))
	k.tick()
	v, _ := activeRoot(t, k)
	setTag := func(tag string) {
		k.db.mu.Lock()
		defer k.db.mu.Unlock()
		for i := range k.db.bundles {
			if k.db.bundles[i].Kind == "dnsroot" && uint64(k.db.bundles[i].Version) == v {
				k.db.bundles[i].Tag = tag
			}
		}
	}
	// The tag is blanked in the store, as a row an older build left would be.
	setTag("")
	before := len(k.db.bundlesOf("dnsroot"))
	file := k.put(k.archive(signv1.Kind_KIND_DNSROOT, 20, map[string]string{"root.zone": string(newer.text)}, 4))
	if err := k.eng.Tick(context.Background()); err == nil {
		t.Fatal("the pass hid that the panel's own state is broken")
	}
	if v2, _ := activeRoot(t, k); v2 != v {
		t.Fatalf("the zone replaced a row whose serial is unknown: v%d", v2)
	}
	if n := len(k.db.bundlesOf("dnsroot")); n != before {
		t.Fatalf("%d rows, had %d: the file left a row behind", n, before)
	}
	if st := k.db.class("dnsroot"); st.LastError != "" {
		t.Fatalf("the class was failed for the panel's own fault: %+v", st)
	}
	if !slicesHas(k.inboxNames(), file) || !k.stagingEmpty() {
		t.Fatal("the file left the inbox, or staging was left behind")
	}
	setTag("2026120400")
	k.tick()
	if _, tag := activeRoot(t, k); tag != "2026120500" {
		t.Fatalf("tag %q: the kept file did not import once the row was repaired", tag)
	}
}

// Many refused uploads leave failed rows above the active one; the zone is still signed again at half its life. (The retention that runs
// just before the re-sign trims those rows, so this holds the end result and cannot tell the window of resignKind apart; O8b-r2-3.)
func TestTheRootReSignFindsTheActiveRowBelowManyFailedOnes(t *testing.T) {
	z := rootAt(t, 2026120400)
	forged := rootAt(t, 2026120400)
	forged.text = bytes.Replace(forged.text, []byte("198.51.100.1"), []byte("203.0.113.66"), 1)
	g := &fakeGetter{bodies: map[string][]byte{rootURL: z.text}}
	k := rootKit(t, z, g, nil)
	k.request("fetch", "", "dnsroot", 0)
	k.tick()
	v1, _ := activeRoot(t, k)
	for i := uint64(0); i < 12; i++ {
		k.put(k.archive(signv1.Kind_KIND_DNSROOT, uint64(v1)+100+i, map[string]string{"root.zone": string(forged.text)}, 4))
		k.tick()
	}
	g.bodies = nil // the clock below would make the class due; keep it from fetching
	k.clock.Add(46*24*time.Hour + 61*time.Minute)
	k.tick()
	if v2, tag := activeRoot(t, k); v2 <= v1 || tag != "2026120400" {
		t.Fatalf("active v%d tag %s: the zone was not signed again (was v%d)", v2, tag, v1)
	}
}
