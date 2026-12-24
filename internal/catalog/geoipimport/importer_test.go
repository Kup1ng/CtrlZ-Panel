package geoipimport

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/geoip"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

var (
	month1 = spec{epoch: testNow.Add(-72 * time.Hour)}
	month2 = spec{epoch: testNow.Add(-24 * time.Hour)}
)

// 10.1 and 3.3: a first set is accepted, its three files stand under their hashes, the names file and active.json beside them, one
// transaction made the three rows active, and the two files nodes use were published, once, as the online run's (no manifest).
func TestFirstSetIsAcceptedAndPublished(t *testing.T) {
	h := newHarness(t)
	v := wantActivated(t, h.online(offerOf(t, month1, "2026-12")))
	if v != 1 || h.pub.count() != 1 {
		t.Fatalf("version %d, %d publishes", v, h.pub.count())
	}
	c := h.pub.calls[0]
	if c.manifest != nil || joinNames(c.files) != "asn.mmdb,country.mmdb" || c.kind != h.imp.Kind() {
		t.Errorf("publish call = %+v", c)
	}
	act := h.activeRows()
	if len(act) != 3 {
		t.Fatalf("active rows = %d", len(act))
	}
	for _, k := range kinds() {
		r := act[tableKind(k)]
		if r.Version != "2026-12" || r.BuildEpoch == nil || r.RevisionID == uuid.Nil {
			t.Errorf("row %+v", r)
		}
		if !h.has(geoip.FileName(k, hex.EncodeToString(r.SHA256))) {
			t.Errorf("the %s file is not under its hash", k)
		}
	}
	if c.country != hex.EncodeToString(act["country"].SHA256) || c.asn != hex.EncodeToString(act["asn"].SHA256) {
		t.Error("the published files are not the active rows'")
	}
	a, err := os.ReadFile(filepath.Join(h.dir, geoip.ActiveFile))
	must(t, err)
	got, err := geoip.ParseActive(a)
	must(t, err)
	if got.City != hex.EncodeToString(act["city"].SHA256) || got.Country != hex.EncodeToString(act["country"].SHA256) || got.ASN != hex.EncodeToString(act["asn"].SHA256) {
		t.Errorf("active.json = %+v", got)
	}
	names, err := os.Open(filepath.Join(h.dir, geoip.NamesFileName(hex.EncodeToString(act["asn"].SHA256))))
	must(t, err)
	defer names.Close()
	n, err := geoip.LoadNames(names)
	if err != nil || n.Name(15169) != "Google LLC" || n.Len() != 2 {
		t.Errorf("names file: %v len %d", err, n.Len())
	}
	rev := h.revByState("accepted")
	if rev == nil || rev.Origin != "online" || rev.LicenceText == nil || *rev.LicenceText != string(licenceText) || *rev.UpstreamVersion != "2026-12" {
		t.Fatalf("revision = %+v", rev)
	}
	var c2 counts
	must(t, json.Unmarshal(rev.Counts, &c2))
	if c2.IRv4 != 65536+10 || c2.IRv6 != 1<<32 || c2.ASNNames != 2 || c2.CityNodes == 0 {
		t.Errorf("counts = %+v", c2)
	}
	if h.state().public["dbip"] != "2026-12" {
		t.Errorf("public source = %q", h.state().public["dbip"])
	}
	if src := h.state().sources["dbip"]; src.State != "ok" || src.LastSuccessAt == nil {
		t.Errorf("source = %+v", src)
	}
	for _, n := range h.listing() {
		if strings.HasPrefix(n, tmpPrefix) || strings.HasPrefix(n, pubPrefix) {
			t.Errorf("%s was left behind", n)
		}
	}
}

// A bundle's run passes the bundle's manifest to Publish, and a bundle's revision says so.
func TestBundleRunPassesItsManifestToPublish(t *testing.T) {
	h := newHarness(t)
	r, err := h.bundle(offerOf(t, month1, "2026-12"))
	must(t, err)
	wantActivated(t, r)
	if m := h.pub.calls[0].manifest; m == nil || m.Version != 7 {
		t.Errorf("manifest = %v", m)
	}
	rev := h.revByState("accepted")
	if rev.Origin != "bundle" {
		t.Errorf("origin = %q", rev.Origin)
	}
	if src := h.state().sources["dbip"]; src.LastSuccessAt == nil || !src.LastSuccessAt.Equal(testNow.Add(-time.Hour)) {
		t.Errorf("the source's time is the bundle's created_at: %+v", src.LastSuccessAt)
	}
}

// The next month replaces the active one; the old rows and files stay for the undo, as `previous`.
func TestNextMonthBecomesActiveAndTheOldOneStaysAsPrevious(t *testing.T) {
	h := newHarness(t)
	wantActivated(t, h.online(offerOf(t, month1, "2026-11")))
	first := h.activeRows()
	if v := wantActivated(t, h.online(offerOf(t, month2, "2026-12"))); v != 2 {
		t.Errorf("version %d", v)
	}
	second := h.activeRows()
	for _, k := range []string{"city", "country", "asn"} {
		if bytes.Equal(first[k].SHA256, second[k].SHA256) {
			t.Errorf("%s did not move", k)
		}
	}
	if h.revByState("accepted") == nil || h.revByState("previous") == nil {
		t.Fatalf("revisions: %+v", h.revs())
	}
	prev := h.revByState("previous")
	if len(h.state().rows) != 6 {
		t.Errorf("rows = %d, want the active three and the previous three", len(h.state().rows))
	}
	for _, r := range h.state().rows {
		if r.RevisionID == prev.ID && (r.Active || !h.has(geoip.FileName(kindOf(t, r.Kind), hex.EncodeToString(r.SHA256)))) {
			t.Errorf("the previous set is active or lost its file: %+v", r)
		}
	}
	if h.state().public["dbip"] != "2026-12" {
		t.Errorf("public = %q", h.state().public["dbip"])
	}
}

func kindOf(t *testing.T, s string) geoip.Kind {
	k, ok := rowKind(s)
	if !ok {
		t.Fatalf("kind %q", s)
	}
	return k
}

// Only the newest previous set is kept (10.1): a third month deletes the rows of the first.
func TestOnlyTheNewestPreviousSetKeepsItsRows(t *testing.T) {
	h := newHarness(t)
	wantActivated(t, h.online(offerOf(t, spec{epoch: testNow.Add(-96 * time.Hour)}, "2026-10")))
	wantActivated(t, h.online(offerOf(t, month1, "2026-11")))
	wantActivated(t, h.online(offerOf(t, month2, "2026-12")))
	if n := len(h.state().rows); n != 6 {
		t.Fatalf("rows = %d, want 6", n)
	}
	for _, r := range h.state().rows {
		if r.Version == "2026-10" {
			t.Errorf("a row of the oldest set stayed: %+v", r)
		}
	}
}

// The same body again is not judged again. Online it is Unchanged and publishes nothing; offered as a file it is answered Activated with the
// version the nodes hold, which is how the engine finishes rows of its own that failed after the importer committed (6.4).
func TestTheSameBodyAgainIsUnchangedOnlineAndActivatedAsAFile(t *testing.T) {
	h := newHarness(t)
	o := offerOf(t, month1, "2026-12")
	wantActivated(t, h.online(o))
	wantUnchanged(t, h.online(o))
	if h.pub.count() != 1 {
		t.Errorf("a repeat published again: %d", h.pub.count())
	}
	r, err := h.bundle(o)
	must(t, err)
	if v := wantActivated(t, r); v != 1 {
		t.Errorf("the version answered is %d, the one published is 1", v)
	}
	if h.pub.count() != 1 {
		t.Errorf("an unchanged bundle published again: %d", h.pub.count())
	}
}

// The same decompressed files in a differently compressed form are the active set too.
func TestTheSameFilesCompressedAnotherWayAreNotNew(t *testing.T) {
	h := newHarness(t)
	o := offerOf(t, month1, "2026-12")
	wantActivated(t, h.online(o))
	o2 := o
	o2.licence = append([]byte("# the same licence with a trailing note\n"), licenceText...)
	// A different licence makes a different revision digest, so the files are staged and found equal to the active ones.
	wantUnchanged(t, h.online(o2))
	if len(h.revs()) != 1 {
		t.Errorf("a revision was made for files already in use: %d", len(h.revs()))
	}
}

// A publish that is refused (a verdict) is a failed import with the rows already active; the same body offered again repeats the step.
func TestAPublishThatFailedIsRepeatedByTheSameBody(t *testing.T) {
	h := newHarness(t)
	o := offerOf(t, month1, "2026-12")
	h.pub.err = updates.ErrPublishRefused
	wantFailed(t, h.online(o), updates.CodeImportFailed)
	if len(h.activeRows()) != 3 || h.revByState("accepted") == nil {
		t.Fatal("the rows were not kept after a refused publish")
	}
	if h.pub.count() != 0 {
		t.Fatal("a refused publish was counted")
	}
	h.pub.err = nil
	r, err := h.bundle(o)
	must(t, err)
	if v := wantActivated(t, r); v != 1 || h.pub.count() != 1 {
		t.Errorf("version %d, %d publishes", v, h.pub.count())
	}
	if m := h.pub.calls[0].manifest; m == nil || m.Version != 0 {
		t.Errorf("the repeat must carry an empty manifest, got %v", m)
	}
}

// A publish that fails for the machinery's reason (a disk) is an error, so the engine takes the stage back and offers the file again.
func TestAPublishThatBrokeIsAnError(t *testing.T) {
	h := newHarness(t)
	h.pub.err = errBoom
	_, err := h.imp.Import(context.Background(), os.DirFS(h.write(offerOf(t, month1, "2026-12"))), nil, updates.OriginOnline)
	if err == nil {
		t.Fatal("no error")
	}
}

// ---- held ----

func firstThenOffer(t *testing.T, second offer) (*harness, updates.Result) {
	h := newHarness(t)
	wantActivated(t, h.online(offerOf(t, month1, "2026-11")))
	return h, h.online(second)
}

func assertHeldNothingMoved(t *testing.T, h *harness, before map[string]string) {
	t.Helper()
	rev := h.revByState("held")
	if rev == nil {
		t.Fatal("no held revision")
	}
	for k, r := range h.activeRows() {
		if hex.EncodeToString(r.SHA256) != before[k] {
			t.Errorf("held content moved the active %s file", k)
		}
	}
	if h.pub.count() != 1 {
		t.Errorf("a held revision was published (%d publishes)", h.pub.count())
	}
	if h.state().sources["dbip"].State != "held" {
		t.Errorf("source state = %q", h.state().sources["dbip"].State)
	}
	n := 0
	for _, r := range h.state().rows {
		if r.RevisionID == rev.ID {
			n++
			if r.Active || !h.has(geoip.FileName(kindOf(t, r.Kind), hex.EncodeToString(r.SHA256))) {
				t.Errorf("a held row is active or has no file: %+v", r)
			}
		}
	}
	if n != 3 {
		t.Errorf("held rows = %d", n)
	}
}

func activeHashes(h *harness) map[string]string {
	m := map[string]string{}
	for k, r := range h.activeRows() {
		m[k] = hex.EncodeToString(r.SHA256)
	}
	return m
}

func TestAFileOfAnotherSizeIsHeldForSize(t *testing.T) {
	h := newHarness(t)
	wantActivated(t, h.online(offerOf(t, month1, "2026-11")))
	before := activeHashes(h)
	big := month2
	big.cityNets = 600
	wantHeld(t, h.online(offerOf(t, big, "2026-12")), "size")
	assertHeldNothingMoved(t, h, before)
	if rev := h.revByState("held"); len(rev.Reasons) != 1 || rev.Reasons[0] != "size" {
		t.Errorf("reasons = %v", rev.Reasons)
	}
}

func TestAMovedIranianSpaceIsHeldForCoverage(t *testing.T) {
	h := newHarness(t)
	wantActivated(t, h.online(offerOf(t, month1, "2026-11")))
	before := activeHashes(h)
	moved := month2
	moved.irV4 = []string{"91.100.0.0/16"}
	wantHeld(t, h.online(offerOf(t, moved, "2026-12")), "coverage")
	assertHeldNothingMoved(t, h, before)
}

func TestAChangedLicenceIsHeld(t *testing.T) {
	h := newHarness(t)
	wantActivated(t, h.online(offerOf(t, month1, "2026-11")))
	before := activeHashes(h)
	o := offerOf(t, month2, "2026-12")
	o.licence = []byte("A different licence.\n")
	wantHeld(t, h.online(o), "licence")
	assertHeldNothingMoved(t, h, before)
}

func TestAFirstSetOutsideTheExpectedTotalsIsHeldForRange(t *testing.T) {
	h := newHarness(t)
	s := month1
	s.irV4 = []string{}
	wantHeld(t, h.online(offerOf(t, s, "2026-12")), "range")
	if len(h.activeRows()) != 0 || h.pub.count() != 0 {
		t.Error("a held first set was activated")
	}
	if h.revByState("held") == nil || h.state().sources["dbip"].State != "held" {
		t.Error("the revision or the source state is wrong")
	}
}

func TestMissingActiveFilesHoldTheNewSetUncompared(t *testing.T) {
	h := newHarness(t)
	wantActivated(t, h.online(offerOf(t, month1, "2026-11")))
	c := h.activeRows()["country"]
	must(t, os.Remove(filepath.Join(h.dir, geoip.FileName(geoip.KindCountry, hex.EncodeToString(c.SHA256)))))
	wantHeld(t, h.online(offerOf(t, month2, "2026-12")), "uncompared")
}

// Every reason that applies is on the row, in a fixed order.
func TestHeldReasonsAreAllOfThem(t *testing.T) {
	h := newHarness(t)
	wantActivated(t, h.online(offerOf(t, month1, "2026-11")))
	s := month2
	s.cityNets = 600
	s.irV4 = []string{"91.100.0.0/16"}
	o := offerOf(t, s, "2026-12")
	o.licence = []byte("Other.\n")
	wantHeld(t, h.online(o), "licence,size,coverage")
}

// A newer revision replaces a held one with its rows (6.3).
func TestANewerRevisionReplacesAHeldOne(t *testing.T) {
	h := newHarness(t)
	wantActivated(t, h.online(offerOf(t, month1, "2026-10")))
	big := month2
	big.cityNets = 600
	wantHeld(t, h.online(offerOf(t, big, "2026-11")), "size")
	old := h.revByState("held")
	good := spec{epoch: testNow.Add(-12 * time.Hour)}
	wantActivated(t, h.online(offerOf(t, good, "2026-12")))
	if h.revByState("held") != nil {
		t.Error("the held revision stayed")
	}
	for _, r := range h.revs() {
		if r.ID == old.ID && r.State != "rejected" {
			t.Errorf("the replaced revision is %q", r.State)
		}
	}
	for _, r := range h.state().rows {
		if r.RevisionID == old.ID {
			t.Errorf("a row of the replaced revision stayed: %+v", r)
		}
	}
}

func TestAcceptReleasesAHeldRevision(t *testing.T) {
	h := newHarness(t)
	wantActivated(t, h.online(offerOf(t, month1, "2026-11")))
	big := month2
	big.cityNets = 600
	wantHeld(t, h.online(offerOf(t, big, "2026-12")), "size")
	held := h.revByState("held")
	admin := uuid.New()
	r, err := h.imp.Accept(context.Background(), held.ID, admin)
	must(t, err)
	if v := wantActivated(t, r); v != 2 {
		t.Errorf("version %d", v)
	}
	acc := h.revByState("accepted")
	if acc == nil || acc.ID != held.ID || acc.DecidedBy != admin || h.revByState("held") != nil || h.revByState("previous") == nil {
		t.Fatalf("revisions: %+v", h.revs())
	}
	for _, row := range h.activeRows() {
		if row.RevisionID != held.ID || row.Version != "2026-12" {
			t.Errorf("active row %+v", row)
		}
	}
	if m := h.pub.calls[1].manifest; m == nil || m.Version != 0 {
		t.Errorf("an accept publishes with an empty manifest, got %v", m)
	}
	if h.state().sources["dbip"].State != "ok" || h.state().public["dbip"] != "2026-12" {
		t.Error("source state or public version not updated")
	}
	if _, err := h.imp.Accept(context.Background(), held.ID, admin); err != ErrNotHeld {
		t.Errorf("a second accept: %v", err)
	}
	if _, err := h.imp.Accept(context.Background(), uuid.New(), admin); err != ErrNotFound {
		t.Errorf("an unknown revision: %v", err)
	}
}

func TestAcceptWithTheFilesGoneFailsAndKeepsTheRevisionHeld(t *testing.T) {
	h := newHarness(t)
	wantActivated(t, h.online(offerOf(t, month1, "2026-11")))
	big := month2
	big.cityNets = 600
	wantHeld(t, h.online(offerOf(t, big, "2026-12")), "size")
	held := h.revByState("held")
	for _, r := range h.state().rows {
		if r.RevisionID == held.ID && r.Kind == "asn" {
			must(t, os.Remove(filepath.Join(h.dir, geoip.FileName(geoip.KindASN, hex.EncodeToString(r.SHA256)))))
		}
	}
	r, err := h.imp.Accept(context.Background(), held.ID, uuid.New())
	must(t, err)
	wantFailed(t, r, updates.CodeFilesMissing)
	if h.revByState("held") == nil || h.pub.count() != 1 {
		t.Error("a failed accept changed something")
	}
}

func TestRejectDropsTheHeldRevisionAndItsRows(t *testing.T) {
	h := newHarness(t)
	wantActivated(t, h.online(offerOf(t, month1, "2026-11")))
	big := month2
	big.cityNets = 600
	o := offerOf(t, big, "2026-12")
	wantHeld(t, h.online(o), "size")
	held := h.revByState("held")
	must(t, h.imp.Reject(context.Background(), held.ID, uuid.New()))
	if h.revByState("held") != nil {
		t.Error("still held")
	}
	for _, r := range h.state().rows {
		if r.RevisionID == held.ID {
			t.Errorf("row stayed: %+v", r)
		}
	}
	if h.state().sources["dbip"].State != "ok" {
		t.Errorf("source state %q", h.state().sources["dbip"].State)
	}
	// Its content is not offered again until the admin reopens it (6.3).
	wantUnchanged(t, h.online(o))
	if err := h.imp.Reject(context.Background(), held.ID, uuid.New()); err != ErrNotHeld {
		t.Errorf("a second reject: %v", err)
	}
}

// ---- refused ----

func TestStructuralFailuresAreRefusedAndRecorded(t *testing.T) {
	cases := map[string]struct {
		spec  func(*spec)
		offer func(*testing.T, *offer)
	}{
		"a City file in the Country place": {offer: func(t *testing.T, o *offer) {
			c, _, _ := spec{epoch: month2.epoch}.files(t)
			o.country = c
		}},
		"a file of another database": {spec: func(s *spec) { s.cityType = "GeoLite2-City" }},
		// The first two of the list are Iranian, and one of them alone would pass (10.1).
		"two known Iranian addresses in the wrong country": {spec: func(s *spec) { s.wrongKnown = []netip.Addr{geoip.Known()[0].Addr, geoip.Known()[1].Addr} }},
		"a file that is not newer than the active one":     {spec: func(s *spec) { s.epoch = month1.epoch.Add(-time.Hour) }},
		// Over the 200,000 names of 10.2: ASNNames stops with ErrNamesRefused, which is a refusal of the file and not an error of the importer.
		"an ASN file with more names than the limit": {spec: func(s *spec) { s.extraASNs = geoip.MaxNameLines }},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			wantActivated(t, h.online(offerOf(t, month1, "2026-11")))
			before := activeHashes(h)
			s := month2
			if c.spec != nil {
				c.spec(&s)
			}
			o := offerOf(t, s, "2026-12")
			if c.offer != nil {
				c.offer(t, &o)
			}
			wantFailed(t, h.online(o), updates.CodeBadFile)
			assertRefused(t, h, before)
			// The same body is not judged again.
			wantUnchanged(t, h.online(o))
		})
	}
}

func assertRefused(t *testing.T, h *harness, before map[string]string) {
	t.Helper()
	for k, r := range h.activeRows() {
		if hex.EncodeToString(r.SHA256) != before[k] {
			t.Errorf("a refused set moved the active %s file", k)
		}
	}
	if h.pub.count() != 1 {
		t.Errorf("a refused set was published")
	}
	if len(h.state().rows) != 3 {
		t.Errorf("a refused set left rows: %d", len(h.state().rows))
	}
	rev := h.revByState("rejected")
	if rev == nil {
		t.Fatal("no rejected revision recorded")
	}
	var doc map[string]string
	must(t, json.Unmarshal(rev.Counts, &doc))
	if doc["refused"] == "" {
		t.Errorf("counts = %s", rev.Counts)
	}
	src := h.state().sources["dbip"]
	if src.State != "failing" || src.Failures != 1 || src.LastError == nil || *src.LastError != "bad_file" {
		t.Errorf("source = %+v", src)
	}
	for _, n := range h.listing() {
		if strings.HasPrefix(n, tmpPrefix) {
			t.Errorf("temporary file left: %s", n)
		}
	}
	if len(h.listing()) != 5 { // the three files, the names file and active.json of the first set
		t.Errorf("directory = %v", h.listing())
	}
}

// A file dated after now is refused and leaves no row: the clock may be what is wrong, and the same body is welcome when it is right.
func TestAFileFromTheFutureLeavesNoRevision(t *testing.T) {
	h := newHarness(t)
	f := spec{epoch: testNow.Add(48 * time.Hour)}
	wantFailed(t, h.online(offerOf(t, f, "2026-12")), updates.CodeBadFile)
	if len(h.revs()) != 0 {
		t.Errorf("revisions: %+v", h.revs())
	}
	if len(h.listing()) != 0 {
		t.Errorf("files: %v", h.listing())
	}
}

func TestBadFilesAreRefusedWithTheirCodes(t *testing.T) {
	cases := map[string]struct {
		mod  func(*offer)
		code updates.Code
	}{
		"not gzip":       {func(o *offer) { o.rawOverride = map[int][]byte{1: []byte("plain text, not gzip")} }, updates.CodeBadFile},
		"hash mismatch":  {func(o *offer) { o.badHash = true }, updates.CodeBadFile},
		"truncated gzip": {func(o *offer) { g := gz(o.country); o.rawOverride = map[int][]byte{2: g[:len(g)/2]} }, updates.CodeBadFile},
		"not an mmdb":    {func(o *offer) { o.asn = []byte("this is not a database") }, updates.CodeBadFile},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			o := offerOf(t, month1, "2026-12")
			c.mod(&o)
			wantFailed(t, h.online(o), c.code)
			if len(h.activeRows()) != 0 || h.pub.count() != 0 {
				t.Error("a bad file reached the rows")
			}
			for _, n := range h.listing() {
				t.Errorf("file left behind: %s", n)
			}
			if h.state().sources["dbip"].State != "failing" {
				t.Errorf("source = %+v", h.state().sources["dbip"])
			}
		})
	}
}

// The cap of 10.1 is on the decompressed bytes: a small gzip that expands past it is refused, and nothing it wrote stays.
func TestADecompressedFileOverTheCapIsTooLarge(t *testing.T) {
	h := newHarness(t)
	h.imp.maxFile = 1 << 10
	wantFailed(t, h.online(offerOf(t, month1, "2026-12")), updates.CodeTooLarge)
	if len(h.listing()) != 0 || len(h.revs()) != 0 {
		t.Errorf("left behind: %v %v", h.listing(), h.revs())
	}
}

func TestAFailedSourceIsRecordedWithItsCodeAndCleared(t *testing.T) {
	h := newHarness(t)
	for i := 1; i <= 2; i++ {
		o := offer{result: fetcher.ResultUnreachable}
		wantFailed(t, h.online(o), updates.CodeUnreachable)
		if src := h.state().sources["dbip"]; src.State != "failing" || src.Failures != int32(i) || *src.LastError != "unreachable" {
			t.Fatalf("source after %d failures = %+v", i, src)
		}
	}
	wantActivated(t, h.online(offerOf(t, month1, "2026-12")))
	if src := h.state().sources["dbip"]; src.State != "ok" || src.Failures != 0 || src.LastError != nil {
		t.Errorf("a success did not clear the failure: %+v", src)
	}
}

func TestADisabledSourceIsLeftAlone(t *testing.T) {
	h := newHarness(t)
	h.db.st.sources["dbip"] = storeSource(false)
	wantUnchanged(t, h.online(offerOf(t, month1, "2026-12")))
	if len(h.revs()) != 0 || len(h.listing()) != 0 || h.pub.count() != 0 {
		t.Error("a disabled source was imported")
	}
}

// D100: until the owner has heard the source table, the registry holds no announced source, and a directory naming dbip is refused as one
// the registry does not fetch, an offline file included.
func TestAnUnannouncedSourceIsRefused(t *testing.T) {
	reg, err := source.Parse([]byte(registryYAML(false)))
	must(t, err)
	h := newHarness(t)
	h.reg = reg
	h.imp = h.newImporter(h.pub)
	o := offerOf(t, month1, "2026-12")
	dir := o.write(t, testRegistry(t)) // written as an announced run would
	r, err := h.imp.Import(context.Background(), os.DirFS(dir), &updates.Manifest{Version: 1}, updates.OriginUpload)
	must(t, err)
	wantFailed(t, r, updates.CodeBadFile)
	if len(h.revs()) != 0 || len(h.listing()) != 0 {
		t.Error("something was imported")
	}
}

// A bundle may list no source and changes nothing. A fetched directory never does: a run that asked no source says so before the
// importer (p6-ops 6.7), so one that arrives all the same is a fault, and "unchanged" would record it as a good fetch.
//
// Mutation: the online empty directory answered unchanged again.
func TestADirectoryWithoutTheSourceIsUnchanged(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	m := fetcher.Manifest{Version: 1, Class: source.ClassGeoIP}
	b, _ := json.Marshal(m)
	must(t, os.WriteFile(filepath.Join(dir, fetcher.ManifestName), b, 0o644))
	r, err := h.imp.Import(context.Background(), os.DirFS(dir), &updates.Manifest{Version: 1}, updates.OriginUpload)
	must(t, err)
	wantUnchanged(t, r)
	r, err = h.imp.Import(context.Background(), os.DirFS(dir), nil, updates.OriginOnline)
	must(t, err)
	wantFailed(t, r, updates.CodeImportFailed)
}

// A transaction that fails in the middle of the release changes nothing: the old set is the active one and no revision exists for the new one.
func TestAFailedTransactionLeavesTheOldSetActive(t *testing.T) {
	h := newHarness(t)
	wantActivated(t, h.online(offerOf(t, month1, "2026-11")))
	before := activeHashes(h)
	h.db.fail = func(op string) error {
		if op == "GeoipVersionActivate:asn" {
			return errBoom
		}
		return nil
	}
	_, err := h.imp.Import(context.Background(), os.DirFS(h.write(offerOf(t, month2, "2026-12"))), nil, updates.OriginOnline)
	if err == nil {
		t.Fatal("no error")
	}
	h.db.fail = nil
	if got := activeHashes(h); len(got) != 3 || got["city"] != before["city"] || got["country"] != before["country"] || got["asn"] != before["asn"] {
		t.Errorf("active rows moved: %v", got)
	}
	if len(h.revs()) != 1 || len(h.state().rows) != 3 || h.pub.count() != 1 {
		t.Errorf("revisions %d rows %d publishes %d", len(h.revs()), len(h.state().rows), h.pub.count())
	}
	// The files of the failed import are named by no row; the sweep takes them after its grace, and a retry of the same body works.
	wantActivated(t, h.online(offerOf(t, month2, "2026-12")))
}

func TestNewRefusesARegistryThatIsNotTheThreeFiles(t *testing.T) {
	reg, err := source.Parse([]byte(strings.Replace(registryYAML(true), "dbip-asn-lite", "dbip-zzz-lite", 1)))
	must(t, err)
	if _, err := New(Config{Registry: reg, DB: newMemDB(), Dir: t.TempDir(), Publisher: &fakePub{}, Published: &fakePub{}}); err == nil {
		t.Error("URLs out of order were accepted")
	}
	if _, err := New(Config{DB: newMemDB(), Dir: t.TempDir(), Publisher: &fakePub{}, Published: &fakePub{}}); err == nil {
		t.Error("no registry was accepted")
	}
}

// A disk, permission or descriptor error while the names file is written is the machinery's: nothing is recorded, and the same body is
// judged again once the disk is fixed. Only the writer's own refusal (too many rows, a number twice) condemns a file.
func TestAnErrorWritingTheNamesFileIsNotARefusal(t *testing.T) {
	h := newHarness(t)
	h.imp.names = func(io.Writer, []geoip.NameRow) error { return errors.New("write names: input/output error") }
	o := offerOf(t, month1, "2026-11")
	if _, err := h.imp.Import(context.Background(), os.DirFS(h.write(o)), nil, updates.OriginOnline); err == nil {
		t.Fatal("a write error was answered as a result")
	}
	if len(h.revs()) != 0 || len(h.state().rows) != 0 {
		t.Errorf("a disk error left %d revisions and %d rows", len(h.revs()), len(h.state().rows))
	}
	if src := h.state().sources["dbip"]; src.State == "failing" || src.Failures != 0 {
		t.Errorf("a disk error marked the source: %+v", src)
	}
	h.imp.names = geoip.WriteNames
	wantActivated(t, h.online(o))
}

func TestNewRequiresThePublishedReader(t *testing.T) {
	if _, err := New(Config{Registry: testRegistry(t), DB: newMemDB(), Dir: t.TempDir(), Publisher: &fakePub{}}); err == nil {
		t.Error("an importer with no reader of what the engine published was built")
	}
}

// A refusal whose digest already has a revision (one the decision did not read) must still be answered Failed(bad_file): on PostgreSQL
// the unique violation aborts the transaction, so the conflict cannot be swallowed inside it.
func TestARefusalWhoseDigestAlreadyHasARevisionIsStillRecorded(t *testing.T) {
	h := newHarness(t)
	wantActivated(t, h.online(offerOf(t, month1, "2026-11")))
	known := h.revByState("accepted")
	snap, err := h.imp.load(context.Background())
	must(t, err)
	v := &verdict{refused: &geoip.CheckError{Kind: geoip.KindASN, Reason: geoip.ReasonRecord}}
	r, err := h.imp.refuse(context.Background(), snap, nil, updates.OriginOnline, known.SHA256, nil, v)
	must(t, err)
	wantFailed(t, r, updates.CodeBadFile)
	if src := h.state().sources["dbip"]; src.State != "failing" || src.Failures != 1 {
		t.Errorf("source = %+v", src)
	}
	if len(h.revs()) != 1 {
		t.Errorf("%d revisions", len(h.revs()))
	}
}

// The names file is written after the big files, so a volume that fills there is the same no_space as one that fills while staging, not
// an error that leaves the run with no code and no alert.
func TestAFullVolumeAtTheNamesFileIsNoSpace(t *testing.T) {
	h := newHarness(t)
	h.imp.names = func(io.Writer, []geoip.NameRow) error { return fmt.Errorf("write names: %w", osDiskFull()) }
	r, err := h.imp.Import(context.Background(), os.DirFS(h.write(offerOf(t, month1, "2026-11"))), nil, updates.OriginOnline)
	must(t, err)
	wantFailed(t, r, updates.CodeNoSpace)
	if src := h.state().sources["dbip"]; src.State != "failing" || src.Failures != 1 {
		t.Errorf("source = %+v", src)
	}
	if len(h.revs()) != 0 {
		t.Errorf("a full volume recorded %d revisions", len(h.revs()))
	}
	h.imp.names = geoip.WriteNames
	wantActivated(t, h.online(offerOf(t, month1, "2026-11")))
}

// A publish refused because the root or the catalog grant has ended says so: the class and the request name the trust root, not a fault of
// the import. The error has the shape of updates.Publish (TestADeadGrantNamesTheRootOfTrustOnTheClass holds the real one).
//
// Mutation: publishResult answering import_failed for every refusal.
func TestAPublishRefusedByAnEndedGrantNamesIt(t *testing.T) {
	for _, c := range []struct {
		cause error
		want  updates.Code
	}{{manifest.ErrRoleExpired, updates.CodeGrantExpired}, {manifest.ErrRootExpired, updates.CodeRootExpired}} {
		h := newHarness(t)
		h.pub.err = fmt.Errorf("%w: %w: %w", updates.ErrPublishRefused, updates.ErrRootOfTrust, c.cause)
		wantFailed(t, h.online(offerOf(t, month1, "2026-12")), c.want)
	}
}
