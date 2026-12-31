package importer

import (
	"testing"
	"testing/fstest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// T-348 (c), spec 6.1 and 6.2: a directory that gets past the manifest guard (a sources.json that ReadManifest accepts, its two files there as
// regular files) but whose content acceptDir refuses answers failed(bad_file), marks the source failing with the code, and leaves everything
// that serves as it was: the accepted revision, the version that is current, the number of versions. The sibling in internal/app only reaches
// the first guard (no sources.json) over the real wiring; this is the refusal that comes from the content, after a version made by a real
// release of this importer (not a fixture row).
//
// Mutations that fail it: acceptDir that accepts a body or a licence that is not gzip; finish that releases or stages a version when a source
// failed and nothing was accepted; a refused source whose row is not marked failing; a failed import that clears or replaces the accepted
// revision; the importer answering unchanged or held for a refused body.
func TestADirectoryThatPassesTheManifestButNotTheContentFailsAndKeepsTheVersion(t *testing.T) {
	good := hosts("a", 50)
	for _, c := range []struct {
		name    string
		corrupt func(d fstest.MapFS)
	}{
		{"the body is not gzip", func(d fstest.MapFS) { d["nocoin/0.gz"] = &fstest.MapFile{Data: []byte("this is not gzip at all")} }},
		{"the licence is not gzip", func(d fstest.MapFS) {
			d["nocoin/"+fetcher.LicenceFile] = &fstest.MapFile{Data: []byte("this is not gzip at all")}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, baseMap())
			first := r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, good))
			if first.Outcome() != updates.OutcomeActivated {
				t.Fatalf("the first import: outcome %v reason %q code %q", first.Outcome(), first.Reason(), first.Code())
			}
			cur, accepted, versions := currentOf(r.db), r.acceptedOf("nocoin"), len(r.db.versions)
			if cur == 0 || accepted == nil || r.db.sources["nocoin"].LastSuccessAt == nil {
				t.Fatalf("no version in force after the first import: current %d accepted %v", cur, accepted)
			}
			revs := len(r.db.revs)

			bad := fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, good)
			c.corrupt(bad)
			// The directory passes the one reader of sources.json: the guard that the sibling test stops at is not what refuses it.
			if _, err := fetcher.ReadManifest(bad, r.reg, source.ClassFilters); err != nil {
				t.Fatalf("the directory must pass ReadManifest, got %v", err)
			}
			for i := 1; i <= 2; i++ {
				res := r.importFilters(bad)
				if res.Outcome() != updates.OutcomeFailed || res.Code() != updates.CodeBadFile {
					t.Fatalf("refusal %d: outcome %v code %q reason %q, want failed(bad_file)", i, res.Outcome(), res.Code(), res.Reason())
				}
				if row := r.db.sources["nocoin"]; row.State != stateFailing || row.LastError == nil || *row.LastError != "bad_file" || row.Failures != int32(i) {
					t.Fatalf("refusal %d: source row %+v, want failing with bad_file and %d failures", i, row, i)
				}
				if got := currentOf(r.db); got != cur || len(r.db.versions) != versions {
					t.Fatalf("refusal %d: current %d (was %d), %d versions (were %d)", i, got, cur, len(r.db.versions), versions)
				}
				if got := r.acceptedOf("nocoin"); got == nil || got.ID != accepted.ID {
					t.Fatalf("refusal %d: the accepted revision changed: %+v", i, got)
				}
				if len(r.db.revs) != revs {
					t.Fatalf("refusal %d: a refused body left a revision row: %d rows, were %d", i, len(r.db.revs), revs)
				}
			}
		})
	}
}
