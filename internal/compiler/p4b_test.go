package compiler

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/identity"
	shared "github.com/Kup1ng/CtrlZ-Shared/locations"

	"github.com/Kup1ng/CtrlZ-Panel/internal/locations"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The compiler's part of the locations and the branded block page (p4b-proxy 6.2).

// tinyPNG is the smallest byte string the validator takes for a logo: the signature and an IHDR that declares a side of 8.
func tinyPNG() []byte {
	b := []byte("\x89PNG\r\n\x1a\n")
	b = binary.BigEndian.AppendUint32(b, 13)
	b = append(b, "IHDR"...)
	b = binary.BigEndian.AppendUint32(b, 8)
	b = binary.BigEndian.AppendUint32(b, 8)
	return append(b, 8, 6, 0, 0, 0, 0, 0, 0, 0)
}

// testNow is the clock of the pure compiles here.
var testNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func ukey(kind, n byte) string { u := uid(kind, n); return string(u[:]) }

func TestPairBitmapIsTheLocationsOnBothNodes(t *testing.T) {
	a, b, c := uid(5, 1), uid(5, 2), uid(5, 3)
	avail := []store.NodeLocation{{Node: a, WireID: 1}, {Node: a, WireID: 9}, {Node: a, WireID: 12}, {Node: b, WireID: 1}, {Node: b, WireID: 9}, {Node: b, WireID: 13}, {Node: c, WireID: 12}}
	got := pairBitmap(avail, a, b)
	// Locations 1 and 9 are on both nodes; 12 and 13 are on one each.
	want := []byte{0b0000_0010, 0b0000_0010}
	if !bytes.Equal(got, want) {
		t.Fatalf("bitmap %08b, want %08b", got, want)
	}
	if bm := pairBitmap(avail, a, c); !bytes.Equal(bm, []byte{0, 0b0001_0000}) {
		t.Fatalf("bitmap of the pair a,c: %08b", bm)
	}
	// No shared location: no bytes at all, so a pair that loses its last one is equal to a pair that never had one.
	if bm := pairBitmap(avail[:3], a, b); bm != nil {
		t.Fatalf("bitmap with nothing in common: %v", bm)
	}
	// The wire bitmap is read back by the shared module as the same set.
	words := shared.BitmapFromBytes(got)
	for _, id := range []uint16{1, 9} {
		if !shared.BitmapHas(words, id) {
			t.Fatalf("location %d missing from the bitmap", id)
		}
	}
	if shared.BitmapHas(words, 12) || shared.BitmapHas(words, 13) {
		t.Fatal("a location on one node is in the bitmap")
	}
}

func TestBuildPairTableCarriesTheBitmapAndAChangeIsAnEntry(t *testing.T) {
	a, b := uid(5, 1), uid(5, 2)
	pair := uid(6, 1)
	spki := bytes.Repeat([]byte{7}, 32)
	m := &Membership{
		Nodes: []store.MemberNode{{ID: a, Status: "active", Slot: 1, DNSIP: "8.8.8.8", ProxyIP: "8.8.8.8", SPKI: spki}, {ID: b, Status: "active", Slot: 2, DNSIP: "8.8.4.4", ProxyIP: "8.8.4.4", SPKI: spki}},
		Pairs: []store.MemberPair{{ID: pair, Primary: a, Fallback: b}}, Global: pair,
		Avail: []store.NodeLocation{{Node: a, WireID: 3}, {Node: b, WireID: 3}},
	}
	first, _ := NextPairTable(m, nil)
	if first == nil || len(first.Pairs) != 1 || !bytes.Equal(first.Pairs[0].LocationBitmap, []byte{0b0000_1000}) {
		t.Fatalf("first table: %v", first)
	}
	// Nothing moved: no new table. A location that leaves one node moves the bitmap, and the comparison alone makes the entry.
	if again, _ := NextPairTable(m, first); again != nil {
		t.Fatal("an unchanged membership made a table")
	}
	m.Avail = m.Avail[:1]
	next, _ := NextPairTable(m, first)
	if next == nil || len(next.Pairs[0].LocationBitmap) != 0 {
		t.Fatalf("after the location left a node: %v", next)
	}
}

// locInput is a tenant input with two locations that both nodes of the global pair have (wire ids 4 and 7), and a third (9) that
// only one has.
func locInput(tenant uuid.UUID) *TenantInput {
	in := newTenantInput()
	in.TenantID = tenant
	a, b := uid(5, 1), uid(5, 2)
	rows := []locations.Row{
		{ID: uid(8, 1), WireID: 4, Key: shared.Key{Country: "DE", City: "Frankfurt"}},
		{ID: uid(8, 2), WireID: 7, Key: shared.Key{Country: "NL", City: "Amsterdam"}},
		{ID: uid(8, 3), WireID: 9, Key: shared.Key{Country: "SE", City: "Stockholm"}},
	}
	snap := locations.Snapshot{Rows: rows, HasGlobal: true, Global: shared.PairRef{A: shared.NodeID(a), B: shared.NodeID(b)}, Nodes: shared.NodeSet{
		shared.NodeID(a): {rows[0].Key: {}, rows[1].Key: {}, rows[2].Key: {}},
		shared.NodeID(b): {rows[0].Key: {}, rows[1].Key: {}},
	}}
	in.Locs = snap.Index()
	in.Maps.Locations = map[uuid.UUID]uint16{uid(8, 1): 4, uid(8, 2): 7, uid(8, 3): 9}
	return in
}

func TestAutoAndRandomCarryTheSetOfTheProfile(t *testing.T) {
	in := locInput(uid(1, 1))
	pid := uid(2, 1)
	in.profile(pid)
	in.Rules = append(in.Rules,
		store.ProfileRule{ProfileID: pid, RuleRow: store.RuleRow{ID: uid(9, 1), Key: "auto.example", MatchKind: "domain", Action: "redirect", Enabled: true, Target: store.Target{Kind: "auto"}}},
		store.ProfileRule{ProfileID: pid, RuleRow: store.RuleRow{ID: uid(9, 2), Key: "rand.example", MatchKind: "domain", Action: "redirect", Enabled: true, Target: store.Target{Kind: "random"}}})
	in.endpoint(uid(3, 1), pid)
	out := CompileTenant(in, testNow)
	if len(out.Problems) != 0 || len(out.Blobs) != 1 {
		t.Fatalf("problems %v, blobs %d", out.Problems, len(out.Blobs))
	}
	var p *Profile
	for _, b := range out.Blobs {
		p = b
	}
	opened, err := blob.Open(p.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for i := 0; i < opened.TargetCount(); i++ {
		tg := opened.Target(uint32(i))
		if tg.Kind != blob.TargetAuto && tg.Kind != blob.TargetRandom {
			continue
		}
		seen++
		// 9 is on one node of the pair only, so it is not in the set (SC 10.1).
		if got := opened.LocSet(tg.SetOff); len(got) != 2 || got[0] != 4 || got[1] != 7 {
			t.Fatalf("set of a target: %v", got)
		}
	}
	if seen != 2 {
		t.Fatalf("%d auto or random targets", seen)
	}
}

func TestEveryRecordCarriesItsAccountHashAndTwoTenantsDiffer(t *testing.T) {
	ta, tb := uid(1, 1), uid(1, 2)
	ia, ib := locInput(ta), locInput(tb)
	ia.profile(uid(2, 1), "x.example")
	ia.endpoint(uid(3, 1), uid(2, 1))
	ib.profile(uid(2, 2), "x.example")
	ib.endpoint(uid(3, 2), uid(2, 2))
	ra := CompileTenant(ia, testNow).Endpoints[ukey(3, 1)]
	rb := CompileTenant(ib, testNow).Endpoints[ukey(3, 2)]
	if ra == nil || rb == nil {
		t.Fatal("no record")
	}
	if !bytes.Equal(ra.AccountHash, identity.AccountHash(ta[:])) || !bytes.Equal(rb.AccountHash, identity.AccountHash(tb[:])) {
		t.Fatal("a record does not carry the hash of its tenant")
	}
	if bytes.Equal(ra.AccountHash, rb.AccountHash) || len(ra.AccountHash) != 16 {
		t.Fatal("two tenants share an account hash")
	}
	// A compile that does not know its tenant writes none: a node takes the Endpoint's own id then.
	ic := newTenantInput()
	ic.profile(uid(2, 3), "x.example")
	ic.endpoint(uid(3, 3), uid(2, 3))
	if r := CompileTenant(ic, testNow).Endpoints[ukey(3, 3)]; r == nil || len(r.AccountHash) != 0 {
		t.Fatal("an account hash without a tenant")
	}
}

func brandedInput(tenant, pid uuid.UUID, rows ...store.CompilerBlockPage) *TenantInput {
	in := locInput(tenant)
	in.profile(pid, "x.example")
	in.Options = []store.ProfileOptions{{ProfileID: pid, OptionsRow: store.OptionsRow{BlockResponse: "branded"}}}
	in.BlockPages = rows
	return in
}

func pageOfRecord(t *testing.T, out *Output, ep uuid.UUID) (*Profile, []byte) {
	t.Helper()
	rec := out.Endpoints[string(ep[:])]
	h := pageHashOf(rec.Base)
	if h == nil {
		t.Fatal("the stack names no page")
	}
	p := out.Blobs[string(h)]
	if p == nil || !p.Page {
		t.Fatal("the page is not among the blobs")
	}
	return p, h
}

func TestBrandedProfileCompilesItsPageAndTheOptsNameIt(t *testing.T) {
	ta := uid(1, 1)
	pid := uid(2, 1)
	logo := tinyPNG()
	in := brandedInput(ta, pid, store.CompilerBlockPage{Profile: pid, Title: "Blocked", Message: "Ask your admin", UnblockMode: "default", Logo: logo})
	in.endpoint(uid(3, 1), pid)
	out := CompileTenant(in, testNow)
	if len(out.Problems) != 0 {
		t.Fatalf("problems %v", out.Problems)
	}
	p, h := pageOfRecord(t, out, uid(3, 1))
	sum := sha256.Sum256(p.Bytes)
	if !bytes.Equal(sum[:], h) {
		t.Fatal("the hash in the options is not the hash of the page blob")
	}
	page := &policyv1.BlockPage{}
	if err := proto.Unmarshal(p.Bytes, page); err != nil {
		t.Fatal(err)
	}
	lsum := sha256.Sum256(logo)
	if page.Title != "Blocked" || page.UnblockMode != policyv1.UnblockMode_UNBLOCK_MODE_REQUEST || !bytes.Equal(page.ProfileId, pid[:]) || !bytes.Equal(page.LogoHash, lsum[:]) || !bytes.Equal(page.Logo, logo) {
		t.Fatalf("the page: %+v", page)
	}
	// The record binds the page with its profile: both hashes, so the page is counted and collected like the profile.
	if got := len(bindings(out.Endpoints[ukey(3, 1)])); got != 2 {
		t.Fatalf("the record binds %d blobs, want the profile and the page", got)
	}
}

func TestABranchedPageThatDoesNotValidateIsTheDefaultPageWithAnAlert(t *testing.T) {
	pid := uid(2, 1)
	in := brandedInput(uid(1, 1), pid, store.CompilerBlockPage{Profile: pid, Title: "bad\x07title", UnblockMode: "none"})
	in.endpoint(uid(3, 1), pid)
	out := CompileTenant(in, testNow)
	found := false
	for _, r := range out.Problems {
		found = found || r == ReasonBlockPage
	}
	if !found {
		t.Fatalf("no alert for a refused page: %v", out.Problems)
	}
	p, _ := pageOfRecord(t, out, uid(3, 1))
	page := &policyv1.BlockPage{}
	if err := proto.Unmarshal(p.Bytes, page); err != nil || page.Title != "" || len(page.Logo) != 0 {
		t.Fatalf("the default page carries tenant text: %+v", page)
	}
	// A branded profile with no row at all is the default page, with no alert.
	in2 := brandedInput(uid(1, 1), pid)
	in2.endpoint(uid(3, 1), pid)
	out2 := CompileTenant(in2, testNow)
	if len(out2.Problems) != 0 {
		t.Fatalf("a missing row raised %v", out2.Problems)
	}
	pageOfRecord(t, out2, uid(3, 1))
}

func TestBlockPageLifecycleThroughTheNode(t *testing.T) {
	e := newEnv(t, nil)
	ta, tb := uid(1, 1), uid(1, 2)
	pa, pb := uid(2, 1), uid(2, 2)
	ia := brandedInput(ta, pa, store.CompilerBlockPage{Profile: pa, Title: "one", UnblockMode: "none"})
	ia.endpoint(uid(3, 1), pa)
	ib := brandedInput(tb, pb, store.CompilerBlockPage{Profile: pb, Title: "one", UnblockMode: "none"})
	ib.endpoint(uid(3, 2), pb)
	e.m.tenants[ta], e.m.tenants[tb] = ia, ib
	e.m.mark(ta, uuid.New())
	e.m.mark(tb, uuid.New())
	e.tick(0)

	// Two tenants, same words, but a page names its profile, so these are two pages and neither tenant's device could reach the other's.
	st := e.node()
	if len(st.BlockPages) != 2 || len(st.Profiles) != 2 {
		t.Fatalf("the node holds %d pages and %d profiles", len(st.BlockPages), len(st.Profiles))
	}
	var first []byte
	for h, bi := range e.c.View().blobs {
		if bi.kind == policyv1.BlobKind_BLOB_KIND_BLOCK_PAGE {
			first = []byte(h)
		}
	}
	if first == nil {
		t.Fatal("the view knows no page")
	}

	// A's page is edited: the new page and a new profile blob are named, the old page goes in del_blobs, and B's page stays.
	ia.BlockPages[0].Title = "two"
	e.m.mark(ta, uuid.New())
	e.settle()
	last := e.entry(e.m.seqs())
	pages := 0
	for _, b := range last.PutBlobs {
		if b.Kind == policyv1.BlobKind_BLOB_KIND_BLOCK_PAGE {
			pages++
		}
	}
	if pages != 1 || len(last.DelBlobs) != 2 {
		t.Fatalf("an edit put %d pages and deleted %d blobs", pages, len(last.DelBlobs))
	}
	st = e.node()
	if len(st.BlockPages) != 2 {
		t.Fatalf("the node holds %d pages after the edit, want B's and the new one", len(st.BlockPages))
	}

	// B's profile stops being branded: its page is not named by anything, and goes.
	ib.Options = nil
	e.m.mark(tb, uuid.New())
	e.settle()
	if st = e.node(); len(st.BlockPages) != 1 {
		t.Fatalf("the node holds %d pages after B left Branded", len(st.BlockPages))
	}
}

func TestOneDefaultPageIsOneBlobForTwoProfilesOfAccount(t *testing.T) {
	// The default page names the profile, so two profiles never share a blob: one profile's unblock request cannot be filed under another.
	ta := uid(1, 1)
	in := brandedInput(ta, uid(2, 1))
	in.profile(uid(2, 2), "y.example")
	in.Options = append(in.Options, store.ProfileOptions{ProfileID: uid(2, 2), OptionsRow: store.OptionsRow{BlockResponse: "branded"}})
	in.endpoint(uid(3, 1), uid(2, 1))
	in.endpoint(uid(3, 2), uid(2, 2))
	out := CompileTenant(in, testNow)
	_, h1 := pageOfRecord(t, out, uid(3, 1))
	_, h2 := pageOfRecord(t, out, uid(3, 2))
	if bytes.Equal(h1, h2) {
		t.Fatal("two profiles share one page blob")
	}
}
