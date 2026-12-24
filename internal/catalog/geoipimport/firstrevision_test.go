package geoipimport

import (
	"context"
	"os"
	"slices"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/geoip"
)

func judgeOffer(t *testing.T, o offer) (FirstRevision, string) {
	t.Helper()
	reg := testRegistry(t)
	dir := o.write(t, reg)
	m, err := fetcher.ReadManifest(os.DirFS(dir), reg, source.ClassGeoIP)
	must(t, err)
	work := t.TempDir()
	got, err := JudgeFirst(context.Background(), reg, os.DirFS(dir), m.Sources[0], work, testNow)
	must(t, err)
	return got, work
}

func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	must(t, err)
	for _, e := range ents {
		t.Errorf("left in the work directory: %s", e.Name())
	}
}

// The real data run judges DB-IP with the importer's own staging and checks. Catches: a judgement that skips the Iranian totals or
// the counts, and decompressed files left behind (the run keeps no file).
func TestJudgeFirstReportsTheSetAndKeepsNoFile(t *testing.T) {
	got, work := judgeOffer(t, offerOf(t, month1, "2026-12"))
	if got.Refused != "" || len(got.Holds) != 0 {
		t.Fatalf("a good set: refused %q, holds %v", got.Refused, got.Holds)
	}
	// The /16 of the fixture and the ten known addresses of Iran.
	if got.IRv4 != 65536+10 || got.IRv6 == 0 {
		t.Errorf("Iranian totals: %d addresses, %d /64s", got.IRv4, got.IRv6)
	}
	if got.CityNodes == 0 || got.ASNNames != 2 || got.Bytes == 0 || got.Built.IsZero() {
		t.Errorf("counts: %+v", got)
	}
	assertEmptyDir(t, work)
}

// Catches: a hold of 10.1 that the run does not report (the licence text and the registry's expect).
func TestJudgeFirstReportsTheHolds(t *testing.T) {
	s := month1
	s.irV4 = []string{}
	o := offerOf(t, s, "2026-12")
	o.licence = []byte("A different licence.\n")
	got, _ := judgeOffer(t, o)
	if !slices.Contains(got.Holds, "licence") || !slices.Contains(got.Holds, "range") {
		t.Fatalf("holds = %v, want licence and range", got.Holds)
	}
}

// R1 is what confirms the compiled list of known addresses (10.1). Catches: a `known` refusal that does not say which address, so
// that the list cannot be fixed from the log.
func TestJudgeFirstNamesTheKnownAddressesThatDisagree(t *testing.T) {
	bad := geoip.Known()[2].Addr
	s := month1
	s.wrongKnown = bad
	got, work := judgeOffer(t, offerOf(t, s, "2026-12"))
	if got.Refused != string(geoip.KindCountry)+"/known" {
		t.Fatalf("refused = %q", got.Refused)
	}
	if len(got.KnownMismatch) != 1 || got.KnownMismatch[0].Addr != bad {
		t.Fatalf("mismatch = %v, want %v", got.KnownMismatch, bad)
	}
	// Both countries are said, and the found one is another than the list's.
	if m := got.KnownMismatch[0]; m.Want != geoip.Known()[2].Country || m.Got == m.Want || m.Got == "" {
		t.Fatalf("countries = %q found %q", m.Want, m.Got)
	}
	assertEmptyDir(t, work)
}
