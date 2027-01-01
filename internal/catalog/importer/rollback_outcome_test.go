package importer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// A rollback whose build cannot run has rolled nothing back. It fails when Rollback answers `ok` for it (the default arm that used to take
// files_missing), which records the request as done and leaves the Updates page without a word.
func TestRollbackThatCannotBuildIsNotAnsweredOK(t *testing.T) {
	r := newRigWith(t, baseMap(), "nocoin", "perflyst/smarttv")
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 100)))
	r.importFilters(fetchOf(t, source.ClassFilters, "perflyst/smarttv", testLicence, t0, plainNames("p", 50)))
	pf := r.acceptedOf("perflyst/smarttv")
	r.db.now = t0.Add(time.Hour)
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0.Add(time.Hour), hosts("a", 95)+hosts("b", 5)))
	smart, _ := r.reg.Get("perflyst/smarttv")
	if err := r.cat.cfg.Disk.RemoveRaw(smart.Dir(), pf.SHA256); err != nil {
		t.Fatal(err)
	}
	res, err := r.cat.Importer(source.ClassFilters).Rollback(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome() != updates.OutcomeFailed || res.Code() != updates.CodeFilesMissing {
		t.Fatalf("outcome %v code %q, want a failure with files_missing", res.Outcome(), res.Code())
	}
}

// A geoip month is three files and three geoip_versions rows that the geoip importer moves. It fails when the catalogue's restore flips the revision
// states of `dbip` itself: the files are there, so nothing but the class check stops it.
func TestRestoreNeverMovesAGeoipRevision(t *testing.T) {
	r := newRig(t, baseMap())
	r.step()
	dbip, ok := r.reg.Get("dbip")
	if !ok {
		t.Fatal("the test registry has no dbip")
	}
	// The row exists and is on, so only the class keeps the restore off it.
	if err := r.db.Do(context.Background(), func(tx Tx) error { return tx.CatalogSourceEnsure("dbip", string(source.ClassGeoIP)) }); err != nil {
		t.Fatal(err)
	}
	prev := r.putRev("dbip", revPrevious, nil, "")
	cur := r.putRev("dbip", revAccepted, nil, "")
	for _, rev := range []*fakeRev{prev, cur} {
		sum := bytes.Repeat([]byte{rev.ID[0]}, 32)
		rev.SHA256 = sum
		var files []RawFile
		for _, n := range r.cat.fileNamesOf(dbip) {
			files = append(files, RawFile{Name: n, Src: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader([]byte("x"))), nil }})
		}
		if err := r.cat.cfg.Disk.PutRaw(dbip.Dir(), sum, files); err != nil {
			t.Fatal(err)
		}
	}
	_, _, err := r.cat.restore(context.Background(), restoreParams{Source: "dbip"}, uuid.New())
	if !errors.Is(err, ErrNothingToRestore) {
		t.Fatalf("restore of dbip: %v, want ErrNothingToRestore", err)
	}
	if prev.State != revPrevious || cur.State != revAccepted {
		t.Fatalf("the geoip revisions moved: previous %s, accepted %s", prev.State, cur.State)
	}
}
