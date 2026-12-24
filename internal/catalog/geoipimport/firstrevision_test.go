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

// R1 is what confirms the compiled list of known addresses (10.1). Catches: a mismatch that is not told when the set passes, so
// that the list goes stale unseen, or not all of them told when it is refused.
func TestJudgeFirstNamesTheKnownAddressesThatDisagree(t *testing.T) {
	list := geoip.Known()
	for _, c := range []struct {
		wrong   []int
		refused bool
	}{{[]int{2}, false}, {[]int{2, 3}, true}} {
		s := month1
		s.wrongKnown = nil
		for _, i := range c.wrong {
			s.wrongKnown = append(s.wrongKnown, list[i].Addr)
		}
		got, work := judgeOffer(t, offerOf(t, s, "2026-12"))
		if want := map[bool]string{true: string(geoip.KindCountry) + "/known", false: ""}[c.refused]; got.Refused != want {
			t.Fatalf("%v wrong: refused = %q", c.wrong, got.Refused)
		}
		if len(got.KnownMismatch) != len(c.wrong) {
			t.Fatalf("%v wrong: told %v", c.wrong, got.KnownMismatch)
		}
		for i, m := range got.KnownMismatch {
			// Both countries are said, and the found one is another than the list's.
			if k := list[c.wrong[i]]; m.Addr != k.Addr || m.Want != k.Country || m.Got != "ZZ" {
				t.Errorf("mismatch = %v", m)
			}
		}
		assertEmptyDir(t, work)
	}
}
