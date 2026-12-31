package importer

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// nrdFetch is a filters bundle of New Domains alone: its four files, each with the header of the upstream and the names given.
func nrdFetch(t *testing.T, r *rig, files ...[]string) fstest.MapFS {
	t.Helper()
	at := r.db.now.Add(-time.Hour).UTC()
	head := fmt.Sprintf("# Last modified: %s\n# Version: %s.25\n", at.Format("2 Jan 2006 15:04 UTC"), at.Format("2006.0102.1504"))
	dir := fstest.MapFS{"hagezi-nrd/" + fetcher.LicenceFile: {Data: gzBytes(t, testLicence)}}
	e := fetcher.Entry{ID: "hagezi-nrd", Result: fetcher.ResultOK, FetchedAt: r.db.now,
		Licence: &fetcher.Blob{Name: fetcher.LicenceFile, SHA256: zeroSHA, Size: int64(len(testLicence))}}
	for i, names := range files {
		body := head + strings.Join(names, "\n") + "\n"
		name := fmt.Sprintf("%d.gz", i)
		dir["hagezi-nrd/"+name] = &fstest.MapFile{Data: gzBytes(t, body)}
		e.Files = append(e.Files, fetcher.Blob{Name: name, SHA256: zeroSHA, Size: int64(len(body))})
	}
	m, err := json.Marshal(fetcher.Manifest{Version: 1, Class: source.ClassFilters, Sources: []fetcher.Entry{e}})
	if err != nil {
		t.Fatal(err)
	}
	dir[fetcher.ManifestName] = &fstest.MapFile{Data: m}
	return dir
}

// TestAReleaseRecordsEveryServiceDomainOfNewDomains is 7 item 6 and 8.5 at the release: each service domain among last month's names is recorded,
// however many there are, and nothing else is. A host below a registrable name that is listed counts too, because that name is what changed hands.
// Mutations, one each: the release does not call the store (nothing recorded); it reads the report's sample of 20 (the last of the 27 are
// missing); the watch runs after the drops (digikala.ir, dropped from the table as .ir, is missing); it records the never-proxied rows too
// (example-bank.com appears); the watch holds the patterns alone, or the hits are matched back by pattern alone (cdn.brand.example is missing);
// a listed sibling of a host counts (cdn.sibling.example appears); one statement a hit (27 calls and more); the hits are not the last write.
func TestAReleaseRecordsEveryServiceDomainOfNewDomains(t *testing.T) {
	var extra, hits []string
	for i := range 25 {
		d := fmt.Sprintf("hit%02d.example", i)
		extra = append(extra, svcJSON(fmt.Sprintf("hit%02d", i), 100+i, "tools", false, d))
		hits = append(hits, d)
	}
	// brand.example is listed and no pattern of ours; of sibling.example only another host is.
	extra = append(extra, svcJSON("brand", 140, "tools", false, "cdn.brand.example"), svcJSON("sibling", 141, "tools", false, "cdn.sibling.example"))
	r := newRigWith(t, baseMap(extra...), "hagezi-nrd")
	// The floors of the real list are millions of names. The map is the registry's own, so lowering it here is what the importer reads.
	nrd, _ := r.reg.Get("hagezi-nrd")
	for mode, e := range nrd.ExpectModes {
		e.Min = 1
		nrd.ExpectModes[mode] = e
	}
	// The four files are the four weeks: hits are spread over them, so a watch of Last Week alone would miss most.
	res := r.importFilters(nrdFetch(t, r,
		append([]string{"fresh-one.example", "digikala.ir", "brand.example", "www.sibling.example"}, hits[:7]...),
		append([]string{"google.com", "example-bank.com"}, hits[7:14]...),
		append([]string{"fresh-two.example"}, hits[14:21]...),
		append([]string{"fresh-three.example"}, hits[21:]...),
	))
	if res.Outcome() != updates.OutcomeActivated {
		t.Fatalf("outcome %v reason %q code %q source %+v", res.Outcome(), res.Reason(), res.Code(), r.db.sources["hagezi-nrd"])
	}
	want := append([]string{"cdn.brand.example", "digikala.ir", "google.com"}, hits...)
	slices.Sort(want)
	if !slices.Equal(r.db.reregistered, want) {
		t.Errorf("recorded as registered again:\n %v\nwant\n %v", r.db.reregistered, want)
	}
	if r.db.reregisteredCalls != 1 || r.db.writtenAfterHits {
		t.Errorf("the hits took %d statements, and a write followed them: %v", r.db.reregisteredCalls, r.db.writtenAfterHits)
	}
}
