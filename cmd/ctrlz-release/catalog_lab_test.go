//go:build ctrlz_lab

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/offline"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/parse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/geoip"
)

// labNow is the clock of these tests: a day after the epoch of the committed GeoIP files, so those are neither in the future nor stale.
var labNow = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

// labEpoch is BuildEpoch of the committed files.
var labEpoch = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

type labNet struct {
	cidr string
	rec  mmdbtype.DataType
}

func labMMDB(t *testing.T, typ string, nets []labNet) []byte {
	t.Helper()
	w, err := mmdbwriter.New(mmdbwriter.Options{DatabaseType: typ, IPVersion: 6, RecordSize: 24, BuildEpoch: labEpoch.Unix(),
		Description: map[string]string{"en": "Ctrl Z lab fixture"}, Languages: []string{"en"}})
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

func labCountry(c string) mmdbtype.DataType {
	return mmdbtype.Map{"country": mmdbtype.Map{"iso_code": mmdbtype.String(c)}}
}

func labASN(n uint32, org string) mmdbtype.DataType {
	return mmdbtype.Map{"autonomous_system_number": mmdbtype.Uint32(n), "autonomous_system_organization": mmdbtype.String(org)}
}

// labGeoIPFiles makes the three files. The addresses of geoip.Known are the one thing that must be real (10.1: the check asks each of them
// for its country); the rest of the Iranian space is two blocks. The organisation names are made up.
func labGeoIPFiles(t *testing.T) map[string][]byte {
	t.Helper()
	var country []labNet
	for _, k := range geoip.Known() {
		country = append(country, labNet{netip.PrefixFrom(k.Addr, k.Addr.BitLen()).String(), labCountry(k.Country)})
	}
	country = append(country, labNet{"91.99.0.0/16", labCountry("IR")}, labNet{"2a01:5ec0::/32", labCountry("IR")})
	city := []labNet{
		{"8.8.8.0/24", mmdbtype.Map{"city": mmdbtype.Map{"names": mmdbtype.Map{"en": mmdbtype.String("Lab Town")}}, "country": mmdbtype.Map{"iso_code": mmdbtype.String("US")}}},
		{"2a00:1450::/32", mmdbtype.Map{"city": mmdbtype.Map{"names": mmdbtype.Map{"en": mmdbtype.String("Lab Village")}}, "country": mmdbtype.Map{"iso_code": mmdbtype.String("IE")}}},
	}
	asn := []labNet{{"30.1.0.0/16", labASN(64500, "Lab Network One")}, {"30.2.0.0/16", labASN(64501, "Lab Network Two")}}
	return map[string][]byte{
		"city.mmdb":    labMMDB(t, "DBIP-City-Lite", city),
		"asn.mmdb":     labMMDB(t, "DBIP-ASN-Lite", asn),
		"country.mmdb": labMMDB(t, "DBIP-Country-Lite", country),
	}
}

// TestLabGeoIPFilesAreWhatTheGeneratorWrites holds the committed files to the generator above, byte for byte (BuildEpoch is fixed, so the same
// input is the same file). The files are committed because the product links no mmdb writer. To regenerate them after a change of the
// generator, name a directory:
//
//	CTRLZ_LABCAT_WRITE=<repo>/internal/catalog/source/labdata go test -tags ctrlz_lab -run TestLabGeoIPFilesAreWhatTheGeneratorWrites ./cmd/ctrlz-release
//
// The test writes there and passes; it never skips, because CI refuses a skip it was not told to expect, and a generator nobody runs is a
// generator whose output drifts from the files unseen. The next test holds the files to what the importer checks, so a change of geoip.Known
// that the files do not follow fails there and not in a lab run.
func TestLabGeoIPFilesAreWhatTheGeneratorWrites(t *testing.T) {
	dir := os.Getenv("CTRLZ_LABCAT_WRITE")
	for name, want := range labGeoIPFiles(t) {
		if dir != "" {
			if err := os.WriteFile(filepath.Join(dir, name), want, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := fs.ReadFile(source.LabData(), name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: the committed file is not what the generator writes; regenerate it (see the comment of this test)", name)
		}
	}
}

// The committed files pass every check the GeoIP importer makes before it releases a first set: the structural check of 10.1, the known
// addresses, the Iranian space inside the registry's range, and the names file. If one of them failed in the lab, the geoip bundle would be
// refused or held and the lab would show nothing of GeoIP.
func TestLabGeoIPFilesPassTheImportersChecks(t *testing.T) {
	reg, err := source.Lab()
	if err != nil {
		t.Fatal(err)
	}
	dbip, _ := reg.Get("dbip")
	dir := t.TempDir()
	kinds := map[geoip.Kind]string{geoip.KindCity: "city.mmdb", geoip.KindASN: "asn.mmdb", geoip.KindCountry: "country.mmdb"}
	maps := map[geoip.Kind]*geoip.Mapped{}
	for k, name := range kinds {
		b, err := fs.ReadFile(source.LabData(), name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
		m, err := geoip.OpenChecked(dir, name, k, geoip.CheckParams{Now: labNow})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		defer m.Close()
		maps[k] = m
	}
	country, asn := maps[geoip.KindCountry].Reader, maps[geoip.KindASN].Reader
	// Every known address, not only enough of them: the lab files are written from the list itself.
	if wrong, err := geoip.CheckKnown(country); err != nil || len(wrong) != 0 {
		t.Fatalf("known addresses: %v %v", wrong, err)
	}
	sp, err := geoip.IRSpace(country)
	if err != nil {
		t.Fatal(err)
	}
	e4, e6 := dbip.ExpectModes["ir_ipv4"], dbip.ExpectModes["ir_ipv6_64s"]
	if err := geoip.CheckRange(sp, e4.Min, e4.Max, e6.Min, e6.Max); err != nil {
		t.Fatalf("the Iranian space is outside the lab registry's range: %v", err)
	}
	if rows, err := geoip.ASNNames(asn); err != nil || len(rows) == 0 {
		t.Fatalf("names: %d rows, %v", len(rows), err)
	}
	// A file dated after the clock is refused (10.1): the fixture must not be dated ahead of a lab whose clock is the build day.
	if _, err := geoip.OpenChecked(dir, "city.mmdb", geoip.KindCity, geoip.CheckParams{Now: labEpoch.Add(-time.Hour)}); err == nil {
		t.Fatal("a file dated after the clock was accepted: the check this test stands on is not running")
	}
}

func runFixture(t *testing.T, class string, extra ...string) (dir, report string) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "out")
	var out bytes.Buffer
	args := append([]string{"fixture", "--class", class, "--out", dir}, extra...)
	if err := cmdCatalog(context.Background(), args, &out, labNow, realDeps()); err != nil {
		t.Fatalf("catalog fixture %s: %v", class, err)
	}
	return dir, out.String()
}

// The directory of each class is the one `build dir` would judge: the fixture is judged by offline.Directory against the lab registry, with the
// same function `build dir` calls (checkDir), and every announced source of the class is in it and ended ok.
func TestFixtureDirectoryPassesTheOfflineCheck(t *testing.T) {
	reg, err := source.Lab()
	if err != nil {
		t.Fatal(err)
	}
	d := deps{registry: source.Lab, getter: nil}
	for _, c := range offline.Classes() {
		t.Run(string(c), func(t *testing.T) {
			dir, report := runFixture(t, string(c))
			rep, err := checkDir(d, offline.Check{Class: c, Now: func() time.Time { return labNow }}, dir, "")
			if err != nil {
				t.Fatalf("offline check: %v\nreport:\n%s", err, report)
			}
			want := 0
			for _, s := range reg.Sources() {
				if s.Class == c && s.Online() && s.Fetchable() {
					want++
				}
			}
			if want == 0 || len(rep.Sources) != want || len(rep.Failed()) != 0 {
				t.Fatalf("%d sources in the directory, %d announced, failed %v", len(rep.Sources), want, rep.Failed())
			}
			if c == source.ClassServices && rep.BaseServices != 3 {
				t.Fatalf("the base holds %d services, want 3", rep.BaseServices)
			}
			// The manifest names what the importer reads, and the files it names are there with the hashes it holds (the check above did
			// that); a stray file would have been refused.
			mf, err := fetcher.ReadManifest(os.DirFS(dir), reg, c)
			if err != nil || len(mf.Sources) != want {
				t.Fatalf("manifest: %v (%d sources)", err, len(mf.Sources))
			}
		})
	}
}

// A fixture directory cannot pass for a real one. Two things hold it back from a production registry, and this test asserts both without
// waiting for a source to be announced:
//
//   - while the embedded registry announces nothing of a class, offline.Directory refuses the directory (the manifest names a source the
//     registry does not fetch). Once every source the fixture holds is announced there that check no longer separates them, so the
//     assertion is dropped for that class and the next one carries it;
//   - the licence text of every fixture source hashes to something other than the registry's licence_sha256, which is the rule the importers
//     judge a first revision by (6.3: a changed licence holds it), so a directory that reached a production panel would be held at import.
//
// The second is checked against the embedded file whatever it announces, so it still bites after sources.yaml announces its first source.
func TestFixtureDirectoryIsRefusedByTheEmbeddedRegistry(t *testing.T) {
	prod, err := source.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	lab, err := source.Lab()
	if err != nil {
		t.Fatal(err)
	}
	if a, b := len(lab.Sources()), len(prod.Sources()); a != b {
		t.Fatalf("the overlay has %d sources and the registry %d: it must change sources and not add or drop one", a, b)
	}
	compared, refused := 0, 0
	for _, c := range offline.Classes() {
		dir, _ := runFixture(t, string(c))
		labRep, err := offline.Directory(os.DirFS(dir), offline.Check{Class: c, Registry: lab, Now: func() time.Time { return labNow }})
		if err != nil {
			t.Fatalf("%s: the lab registry does not accept its own fixture: %v", c, err)
		}
		allAnnounced := true
		for _, line := range labRep.Sources {
			ps, ok := prod.Get(line.ID)
			if !ok {
				t.Fatalf("%s: the fixture holds %s, which the embedded registry does not have", c, line.ID)
			}
			allAnnounced = allAnnounced && ps.Fetchable()
			want, ok := ps.LicenceHash()
			if !ok {
				// validate refuses an announced source without a hash, so a source with none is not fetched and the directory arm below refuses it.
				if ps.Fetchable() {
					t.Fatalf("%s: announced in the embedded registry without a licence hash", line.ID)
				}
				continue
			}
			// The licence is stored gzipped, like a list; the hash the manifest and the registry hold is of the text.
			zr, err := os.Open(filepath.Join(dir, ps.Dir(), fetcher.LicenceFile))
			if err != nil {
				t.Fatalf("%s: %v", line.ID, err)
			}
			gz, err := gzip.NewReader(zr)
			if err != nil {
				t.Fatalf("%s: %v", line.ID, err)
			}
			text, err := io.ReadAll(gz)
			zr.Close()
			if err != nil {
				t.Fatalf("%s: %v", line.ID, err)
			}
			if sum := sha256.Sum256(text); bytes.Equal(sum[:], want) {
				t.Fatalf("%s: the fixture licence has the hash the embedded registry holds, so an importer would not hold the fixture", line.ID)
			}
			compared++
		}
		if allAnnounced {
			continue
		}
		chk := offline.Check{Class: c, Registry: prod, Now: func() time.Time { return labNow }}
		if _, err := offline.Directory(os.DirFS(dir), chk); err == nil {
			t.Fatalf("the embedded registry accepted the fixture directory of %s", c)
		}
		refused++
	}
	if compared+refused == 0 {
		t.Fatal("nothing was asserted: every class is announced in the embedded registry and none holds a licence hash")
	}
}

// The seam the lab needs: the wiring of the real binary (realDeps) judges the fixture directory the way the lab registry does, so `build dir`
// makes the unsigned data bundle that lab-release.sh signs. Before Load answered with the overlay the directory was written and then refused
// here, by a registry in which no source was announced (LABCAT-r1-1).
func TestBuildDirAcceptsTheFixtureThroughTheProductionWiring(t *testing.T) {
	for _, c := range offline.Classes() {
		dir, _ := runFixture(t, string(c))
		out := filepath.Join(t.TempDir(), "bundle")
		var stdout, stderr bytes.Buffer
		args := []string{"build", "dir", "--kind", string(c), "--from", dir, "--out", out}
		if code := runWith(args, &stdout, &stderr, labNow, realDeps()); code != 0 {
			t.Fatalf("%s: build dir exit %d: %s", c, code, stderr.String())
		}
		if _, err := os.Stat(out); err != nil {
			t.Fatalf("%s: no bundle directory: %v", c, err)
		}
		var chk bytes.Buffer
		if err := cmdCatalog(context.Background(), []string{"check", "--class", string(c), "--dir", dir}, &chk, labNow, realDeps()); err != nil {
			t.Fatalf("%s: catalog check: %v", c, err)
		}
	}
}

// The base passes with the floors on (6.1: `filters` waits until it does), and each floor is real: cut to under the floor, the judgement refuses
// (the never-proxied list also counts the row of the Iranian service, hence 102).
func TestFixtureBaseFloorsAreReal(t *testing.T) {
	reg, err := source.Lab()
	if err != nil {
		t.Fatal(err)
	}
	var filters []string
	seen := map[string]bool{}
	for _, m := range reg.Modes() {
		if f := m.Key.Filter(); !seen[f] {
			seen[f] = true
			filters = append(filters, f)
		}
	}
	judge := func(f base.Files) base.Judgement {
		b, err := base.Parse(f)
		if err != nil {
			t.Fatal(err)
		}
		return base.Judge(base.JudgeInput{Base: b, Now: labNow, Filters: filters})
	}
	if j := judge(labBaseFiles(labNow)); j.Refused() {
		for _, l := range j.Lines {
			if l.Failed() {
				t.Errorf("%s failed: %+v", l.ID, l)
			}
		}
		t.Fatal("the fixture base is refused with the floors on")
	}
	for _, c := range []struct {
		file string
		drop int
	}{{base.FileNoRedirect, 102}, {base.FileProtected, 21}, {base.FileDenylist, 11}} {
		f := labBaseFiles(labNow)
		lines := strings.Split(strings.TrimRight(string(f[c.file]), "\n"), "\n")
		f[c.file] = []byte(strings.Join(lines[:len(lines)-c.drop], "\n") + "\n")
		if !judge(f).Refused() {
			t.Errorf("%s: the base is judged with %d rows fewer than the fixture holds and still passes: the floor is not applied", c.file, c.drop)
		}
	}
}

var nameRE = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9.!-]*\.[A-Za-z]{2,}`)

// No line of a real list is in the fixture: every name in every list file, in the base and in the licence text is a documentation name, and a
// name of the lists is not there by accident of its own (it is the id of its source and an index).
func TestFixtureHoldsDocumentationNamesOnly(t *testing.T) {
	ok := func(n string) bool {
		for _, d := range []string{".example.com", ".example.net", ".example.org", "example.com", "example.net", "example.org"} {
			if strings.HasSuffix(n, d) {
				return true
			}
		}
		return false
	}
	judge := func(what string, b []byte) error {
		var bad []string
		for _, line := range strings.Split(string(b), "\n") {
			l := strings.TrimSpace(line)
			if l == "" || l[0] == '#' || l[0] == '!' || l[0] == '[' {
				continue
			}
			for _, n := range nameRE.FindAllString(l, -1) {
				n = strings.ToLower(strings.TrimPrefix(n, "domain:"))
				if !ok(n) {
					bad = append(bad, n)
				}
			}
		}
		if len(bad) > 0 {
			return fmt.Errorf("%s: not documentation names: %v", what, bad[:min(3, len(bad))])
		}
		return nil
	}
	for _, c := range []string{"filters", "services"} {
		dir, _ := runFixture(t, c)
		err := filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() || filepath.Base(p) == "sources.json" {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if strings.HasSuffix(p, ".gz") {
				zr, err := gzip.NewReader(bytes.NewReader(b))
				if err != nil {
					return err
				}
				if b, err = io.ReadAll(zr); err != nil {
					return err
				}
			}
			rel, _ := filepath.Rel(dir, p)
			if strings.Contains(filepath.ToSlash(rel), "base/") && strings.HasSuffix(rel, ".json") {
				// services.json holds slugs, names and the domains of three services; its domains are the lines to judge.
				var ds []string
				for _, m := range regexp.MustCompile(`"pattern": "([^"]+)"`).FindAllStringSubmatch(string(b), -1) {
					ds = append(ds, m[1])
				}
				b = []byte(strings.Join(ds, "\n"))
			}
			return judge(rel, b)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// The check can fail: a line that names a real host is found.
	if judge("planted", []byte("0.0.0.0 ads.doubleclick.net\n")) == nil {
		t.Fatal("the documentation check let a real host through")
	}
}

// The directory is a function of the clock and nothing else: two runs at one instant write the same bytes, so a bundle made twice from one
// build is the same bundle and a diff of two lab runs shows a change of the code and not of the dice.
func TestFixtureIsReproducible(t *testing.T) {
	for _, c := range []string{"filters", "services", "geoip"} {
		a, _ := runFixture(t, c)
		b, _ := runFixture(t, c)
		sums := func(dir string) map[string]string {
			out := map[string]string{}
			_ = filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
				if err == nil && !e.IsDir() {
					rel, _ := filepath.Rel(dir, p)
					if rb, rerr := os.ReadFile(p); rerr == nil {
						out[filepath.ToSlash(rel)] = fmt.Sprintf("%x", rb)
					}
				}
				return nil
			})
			return out
		}
		sa, sb := sums(a), sums(b)
		if len(sa) == 0 || len(sa) != len(sb) {
			t.Fatalf("%s: %d and %d files", c, len(sa), len(sb))
		}
		var diff []string
		for k, v := range sa {
			// sources.json carries each entry's fetch time, which the fixture takes from the clock it is given, so it is the same too.
			if sb[k] != v {
				diff = append(diff, k)
			}
		}
		sort.Strings(diff)
		if len(diff) > 0 {
			t.Fatalf("%s: files differ between two runs: %v", c, diff[:min(3, len(diff))])
		}
	}
}

// The command keeps its own usage: a class it does not know, a base for a class that has none, and an output directory that exists (the
// fetch refuses to write over one).
func TestFixtureCommandRefusals(t *testing.T) {
	d := t.TempDir()
	for _, args := range [][]string{
		{"fixture", "--class", "nope", "--out", filepath.Join(d, "a")},
		{"fixture", "--class", "filters", "--out", filepath.Join(d, "b"), "--base", d},
		{"fixture", "--class", "filters"},
		{"fixture", "--class", "filters", "--out", d},
	} {
		if err := cmdCatalog(context.Background(), args, io.Discard, labNow, realDeps()); err == nil {
			t.Errorf("%v: no error", args)
		}
	}
}

// Every list of the fixture is read by the importer's own parsers under the registry's own rules, the way the first import will read it: the
// header stamps parse in the form of the source and are not ahead of the clock, "Number of entries" is the count that parsed, nothing is
// dropped or unparsable, the count is in the range, and each cut of the geosite export and of the base finds its list. This is the part of the
// importer (6.2 and 6.3) that runs without a database, so a fixture that the importer would hold or fail is found here.
func TestFixtureListsPassTheImportersParsers(t *testing.T) {
	reg, err := source.Lab()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	read := func(dir, rel string) []byte {
		f, err := os.Open(filepath.Join(dir, rel))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		zr, err := gzip.NewReader(f)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(zr)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	judged := 0
	judge := func(id string, s source.Source, st *parse.Stats, n int64) {
		t.Helper()
		judged++
		if n != labList || st.Bad != 0 || st.ParseFails() || len(st.Drops) != 0 {
			t.Errorf("%s: %d entries, %d bad, drops %v", id, n, st.Bad, st.Drops)
		}
		if !(source.Expect{Min: s.Expect.Min, Max: s.Expect.Max}).Contains(n) && s.Expect.Max > 0 {
			t.Errorf("%s: %d entries outside %d..%d", id, n, s.Expect.Min, s.Expect.Max)
		}
	}
	for _, c := range []string{"filters", "services"} {
		dir, _ := runFixture(t, c)
		mf, err := fetcher.ReadManifest(os.DirFS(dir), reg, source.Class(c))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range mf.Sources {
			s, _ := reg.Get(e.ID)
			if s.Format == source.FormatGeositePlan {
				whole := read(dir, s.Dir()+"/"+e.Files[0].Name)
				cuts := 0
				for _, o := range reg.Sources() {
					if o.Cut == nil || o.Cut.From != s.ID {
						continue
					}
					cuts++
					var n int64
					st, err := parse.Cut(ctx, bytes.NewReader(whole), parse.SpecFor(s), parse.SpecFor(o), o.Cut.List, func(*parse.Entry) error { n++; return nil })
					if err != nil {
						t.Errorf("%s: %v", o.ID, err)
						continue
					}
					judge(o.ID, o, st, n)
				}
				if cuts == 0 {
					t.Errorf("%s: the export has no cut in the registry", s.ID)
				}
				continue
			}
			var n int64
			st, err := parse.Parse(ctx, bytes.NewReader(read(dir, s.Dir()+"/"+e.Files[0].Name)), parse.SpecFor(s), func(*parse.Entry) error { n++; return nil })
			if err != nil {
				t.Errorf("%s: %v", s.ID, err)
				continue
			}
			judge(s.ID, s, st, n)
			stamps, err := st.Header.Stamps(s.Header.DateForm, s.Header.Required)
			if err != nil {
				t.Errorf("%s: %v", s.ID, err)
			} else if err := parse.CheckStamps(labNow, stamps, parse.Stamps{}); err != nil {
				t.Errorf("%s: %v", s.ID, err)
			}
			if len(s.Header.Required) > 0 {
				if got, ok := st.Header.Entries(); s.Header.Required[len(s.Header.Required)-1] == parse.KeyEntries && (!ok || got != n) {
					t.Errorf("%s: Number of entries %d, parsed %d", s.ID, got, n)
				}
			}
		}
		if c == "services" {
			b := labBaseFiles(labNow)
			for _, o := range reg.Sources() {
				if o.Cut == nil || o.Cut.From != "base" {
					continue
				}
				var n int64
				st, err := parse.Parse(ctx, bytes.NewReader(b[o.Cut.File]), parse.SpecFor(o), func(*parse.Entry) error { n++; return nil })
				if err != nil {
					t.Errorf("%s: %v", o.ID, err)
					continue
				}
				if n == 0 || st.Bad != 0 || !(source.Expect{Min: o.Expect.Min, Max: o.Expect.Max}).Contains(n) {
					t.Errorf("%s: %d entries, %d bad", o.ID, n, st.Bad)
				}
			}
		}
	}
	if judged < 55 {
		t.Fatalf("only %d lists were judged: the loop does not reach the registry", judged)
	}
}

// A panel is installed with the seeded catalogue, so the fixture's base has to be one such a panel accepts: its ids name no
// seeded slug (S1), and with --seed it keeps the seeded never-proxied rows (S11). The lab's panel held the base on every install
// and raised catalog_change_held. Mutations caught: wire ids 1, 2 and 3 again; --seed adds no row.
func TestTheFixtureBaseSuitsASeededPanel(t *testing.T) {
	seed := os.DirFS(filepath.Join("..", "..", "migrations", "seed"))
	rows := func(name string) [][]any {
		b, err := fs.ReadFile(seed, name)
		if err != nil {
			t.Fatal(err)
		}
		var d struct {
			Rows [][]any `json:"rows"`
		}
		if err := json.Unmarshal(b, &d); err != nil || len(d.Rows) == 0 {
			t.Fatalf("%s: %v", name, err)
		}
		return d.Rows
	}
	files := labBaseFiles(labNow)
	var svcs []struct {
		Slug   string `json:"slug"`
		WireID uint32 `json:"wire_id"`
	}
	if err := json.Unmarshal(files[base.FileServices], &svcs); err != nil || len(svcs) == 0 {
		t.Fatalf("services: %v", err)
	}
	held := map[uint32]bool{}
	for _, r := range rows("catalog_service.json") {
		held[uint32(r[1].(float64))] = true
	}
	for _, s := range svcs {
		if held[s.WireID] || s.WireID >= check.FirstAdminID {
			t.Errorf("%s takes the wire id %d, which the seed holds or which is the admin's", s.Slug, s.WireID)
		}
	}
	if err := keepSeededNoRedirect(files, seed); err != nil {
		t.Fatal(err)
	}
	lines := map[string]bool{}
	for _, l := range strings.Split(string(files[base.FileNoRedirect]), "\n") {
		lines[l] = true
	}
	for _, r := range rows("catalog_no_redirect_domain.json") {
		if !lines[r[1].(string)+" "+r[0].(string)] {
			t.Fatalf("a seeded never-proxied row is not in the fixture's list")
		}
	}
}

// The base of real size is a base directory, and every step of the build machine takes it as it takes the private one of the night:
// fetch and check with --base-only, then build dir with --base-only, through the wiring of the lab binary.
//
// Mutations that fail it: a directory that holds a file the base reader does not know; a base the offline judgement refuses with
// the floors on; a flag that is taken and ignored.
func TestARealSizeBaseGoesTheWayOfTheNight(t *testing.T) {
	seed := filepath.Join("..", "..", "migrations", "seed")
	tmp := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if code := runWith(args, &stdout, &stderr, labNow, realDeps()); code != 0 {
			t.Fatalf("%v: exit %d: %s", args[:3], code, stderr.String())
		}
		return stdout.String()
	}
	dir, in := filepath.Join(tmp, "base"), filepath.Join(tmp, "in")
	report := run("catalog", "fixture", "--real-size", "first", "--seed", seed, "--suffix", "vmlab-faults.com", "--out", dir)
	if !strings.Contains(report, "1016 services, 129900 never-proxied rows") {
		t.Errorf("the report: %s", report)
	}
	run("catalog", "fetch", "--class", "services", "--base", dir, "--base-only", "--out", in)
	run("catalog", "check", "--class", "services", "--base-only", "--dir", in)
	bundle := filepath.Join(tmp, "bundle")
	run("build", "dir", "--kind", "services", "--base-only", "--from", in, "--out", bundle)
	if _, err := os.Stat(filepath.Join(bundle, "base", base.FileNoRedirect)); err != nil {
		t.Fatalf("the bundle directory holds no never-proxied list: %v", err)
	}
}

// Mutations that fail it: --real-size taken together with a class or a base, so that one of the two is silently dropped; a run
// with no seed or no zone; an existing directory written over.
func TestRealSizeRefusals(t *testing.T) {
	seed := filepath.Join("..", "..", "migrations", "seed")
	d := t.TempDir()
	args := func(extra ...string) []string {
		return append([]string{"fixture", "--out", filepath.Join(d, "x")}, extra...)
	}
	for _, a := range [][]string{
		args("--real-size", "first", "--suffix", "vmlab-faults.com"),
		args("--real-size", "first", "--seed", seed),
		args("--suffix", "vmlab-faults.com", "--seed", seed, "--class", "services"),
		args("--real-size", "first", "--seed", seed, "--suffix", "vmlab-faults.com", "--class", "services"),
		args("--real-size", "first", "--seed", seed, "--suffix", "vmlab-faults.com", "--base", d),
		args("--real-size", "other", "--seed", seed, "--suffix", "vmlab-faults.com"),
		{"fixture", "--real-size", "first", "--seed", seed, "--suffix", "vmlab-faults.com", "--out", d},
	} {
		if err := cmdCatalog(context.Background(), a, io.Discard, labNow, realDeps()); err == nil {
			t.Errorf("%v: no error", a)
		}
		if _, err := os.Stat(filepath.Join(d, "x")); err == nil {
			t.Fatalf("%v: it wrote a directory", a)
		}
	}
}
