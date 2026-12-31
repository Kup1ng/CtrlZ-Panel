package fetcher

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

const geoBase = "https://g.example.org/dbip-"

func geoURLs(month string) []string {
	return []string{geoBase + "city-lite-" + month + ".mmdb.gz", geoBase + "asn-lite-" + month + ".mmdb.gz", geoBase + "country-lite-" + month + ".mmdb.gz"}
}

func geoRegistry(t *testing.T) *source.Registry {
	return registry(t, geoSource("dbip",
		geoBase+"city-lite-{yyyy-mm}.mmdb.gz", geoBase+"asn-lite-{yyyy-mm}.mmdb.gz", geoBase+"country-lite-{yyyy-mm}.mmdb.gz"))
}

func serveMonth(g *fakeGetter, month, tag string) [][]byte {
	var bodies [][]byte
	for i, u := range geoURLs(month) {
		b := gz([]byte(tag + string(rune('0'+i))))
		bodies = append(bodies, b)
		g.set(u, reply{body: b})
	}
	return bodies
}

// 10.1: the three files are the ones the GeoIP source names, taken as the upstream published them (already gzip, so not gzipped again),
// for this month.
func TestGeoIPFilesAreStoredAsPublished(t *testing.T) {
	g := newFake()
	g.set(licenceURL, reply{body: licenceText})
	bodies := serveMonth(g, "2026-12", "dec")
	serveMonth(g, "2026-11", "nov")
	dir, m := mustRun(t, newFetcher(t, geoRegistry(t), &memState{}), source.ClassGeoIP, g)
	e := entryOf(t, m, "dbip")
	if e.Result != ResultOK || e.Month != "2026-12" || len(e.Files) != 3 || e.ETag != "" {
		t.Fatalf("entry = %+v", e)
	}
	for i, b := range bodies {
		got, err := os.ReadFile(filepath.Join(dir, "dbip", e.Files[i].Name))
		if err != nil || string(got) != string(b) {
			t.Errorf("file %d was changed on its way to disk (err %v)", i, err)
		}
		if e.Files[i].SHA256 != hexsum(b) || e.Files[i].Size != int64(len(b)) {
			t.Errorf("file %d hash or size: %+v", i, e.Files[i])
		}
	}
	for _, u := range g.urls() {
		for _, old := range geoURLs("2026-11") {
			if u == old {
				t.Errorf("last month's file %s was asked for although this month's were there", u)
			}
		}
	}
}

// 5.4: "this month's name, then last month's". A month that is not published whole is given up for the month before, whole, and nothing of
// the first try stays. Only a 404 does that.
func TestGeoIPFallsBackToLastMonthWhole(t *testing.T) {
	for name, missing := range map[string]int{"the first file": 0, "the last file": 2} {
		t.Run(name, func(t *testing.T) {
			g := newFake()
			g.set(licenceURL, reply{body: licenceText})
			serveMonth(g, "2026-12", "dec")
			nov := serveMonth(g, "2026-11", "nov")
			g.set(geoURLs("2026-12")[missing], reply{status: 404})
			dir, m := mustRun(t, newFetcher(t, geoRegistry(t), &memState{}), source.ClassGeoIP, g)
			e := entryOf(t, m, "dbip")
			if e.Result != ResultOK || e.Month != "2026-11" {
				t.Fatalf("entry = %+v", e)
			}
			for i, b := range nov {
				got, _ := os.ReadFile(filepath.Join(dir, "dbip", e.Files[i].Name))
				if string(got) != string(b) {
					t.Errorf("file %d is not last month's", i)
				}
			}
		})
	}

	// A server error or a refusal other than 404 is not "not published yet": no fallback, the source fails.
	for _, status := range []int{500, 403} {
		g := newFake()
		g.set(licenceURL, reply{body: licenceText})
		serveMonth(g, "2026-12", "dec")
		serveMonth(g, "2026-11", "nov")
		g.set(geoURLs("2026-12")[0], reply{status: status})
		dir, m := mustRun(t, newFetcher(t, geoRegistry(t), &memState{}), source.ClassGeoIP, g)
		if e := entryOf(t, m, "dbip"); !e.Result.Failed() || exists(dir, "dbip") {
			t.Fatalf("status %d: entry = %+v", status, e)
		}
		for _, u := range g.urls() {
			if u == geoURLs("2026-11")[0] {
				t.Errorf("status %d fell back to last month", status)
			}
		}
	}

	// Neither month: refused, nothing left.
	g := newFake()
	g.set(licenceURL, reply{body: licenceText})
	dir, m := mustRun(t, newFetcher(t, geoRegistry(t), &memState{}), source.ClassGeoIP, g)
	if e := entryOf(t, m, "dbip"); code(e.Result) != updates.CodeRefused || exists(dir, "dbip") {
		t.Fatalf("entry = %+v", e)
	}
}

// The month before is computed from the first of the month: from the 31st, "a month earlier" would be the 3rd of this one.
func TestLastMonthFromTheEndOfAMonthAndAYear(t *testing.T) {
	for _, tc := range []struct {
		now         time.Time
		this, prior string
	}{
		{time.Date(2026, 3, 31, 23, 59, 0, 0, time.UTC), "2026-03", "2026-02"},
		{time.Date(2027, 1, 31, 0, 0, 0, 0, time.UTC), "2027-01", "2026-12"},
		{time.Date(2026, 5, 31, 0, 0, 0, 0, time.UTC), "2026-05", "2026-04"},
		// 23:30 in UTC-5 is the next day in UTC: the file names follow UTC.
		{time.Date(2026, 12, 31, 23, 30, 0, 0, time.FixedZone("x", -5*3600)), "2027-01", "2026-12"},
	} {
		g := newFake()
		g.set(licenceURL, reply{body: licenceText})
		serveMonth(g, tc.prior, "prior")
		_, m := mustRun(t, newFetcherAt(t, geoRegistry(t), &memState{}, tc.now), source.ClassGeoIP, g)
		if e := entryOf(t, m, "dbip"); e.Month != tc.prior || e.Result != ResultOK {
			t.Errorf("%v: entry = %+v, want month %s (this month %s was not published)", tc.now, e, tc.prior, tc.this)
		}
		if first := g.urls()[1]; first != geoURLs(tc.this)[0] {
			t.Errorf("%v: the first try was %s", tc.now, first)
		}
	}
}

// A body that is not gzip (an error page that came with a 200) is refused, not kept.
func TestGeoIPFileThatIsNotGzipIsRefused(t *testing.T) {
	g := newFake()
	g.set(licenceURL, reply{body: licenceText})
	serveMonth(g, "2026-12", "dec")
	g.set(geoURLs("2026-12")[1], reply{body: []byte("<html>busy</html>")})
	dir, m := mustRun(t, newFetcher(t, geoRegistry(t), &memState{}), source.ClassGeoIP, g)
	if e := entryOf(t, m, "dbip"); code(e.Result) != updates.CodeBadFile || exists(dir, "dbip") {
		t.Fatalf("entry = %+v", e)
	}
}
