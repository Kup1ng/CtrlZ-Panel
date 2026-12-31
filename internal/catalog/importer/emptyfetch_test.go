package importer

import (
	"context"
	"encoding/json"
	"testing"
	"testing/fstest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// A fetch run that asked no source says so before the importer (p6-ops 6.7). A fetched directory with no source in it is therefore a fault,
// and answered "unchanged" it would be recorded as a good fetch of the class.
//
// Mutation: the online empty directory answered unchanged again.
func TestAFetchedDirectoryWithNoSourceIsAFault(t *testing.T) {
	r := newRig(t, baseMap())
	for _, class := range []source.Class{source.ClassFilters, source.ClassServices} {
		m, err := json.Marshal(fetcher.Manifest{Version: 1, Class: class})
		if err != nil {
			t.Fatal(err)
		}
		res, err := r.cat.Importer(class).Import(context.Background(), fstest.MapFS{fetcher.ManifestName: {Data: m}}, nil, updates.OriginOnline)
		if err != nil {
			t.Fatalf("%s: %v", class, err)
		}
		if res.Outcome() != updates.OutcomeFailed || res.Code() != updates.CodeImportFailed {
			t.Errorf("%s: outcome %v code %q, want failed with import_failed", class, res.Outcome(), res.Code())
		}
	}
}
