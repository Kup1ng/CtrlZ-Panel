package compiler

import (
	"bytes"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/sysnames"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Package C1 (p6-catalog 11.1, 6.5): the reference is built from rows alone, and a version that two nodes failed is swapped back.

func fullCatalogRow(version uint64) *store.CatalogVersionRow {
	h := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	return &store.CatalogVersionRow{
		Version: version, Key: bytes.Repeat([]byte{4}, 16), SysnamesVersion: 99, // the column says 99; the binary's number is what goes out
		// Rows in an order the reference must not keep: filters by wire id, files by kind.
		Tables: []store.CatalogTableRow{{FilterWire: 3, ModeWire: 1, Hash: h(3), Size: 30}, {FilterWire: 1, ModeWire: 2, Hash: h(2), Size: 20}, {FilterWire: 1, ModeWire: 1, Hash: h(1), Size: 10}},
		Files:  []store.CatalogFile{{Kind: "no_redirect", Hash: h(8), Size: 80}, {Kind: "service", Hash: h(6), Size: 60}, {Kind: "category", Hash: h(7), Size: 70}},
		Rewrites: []store.CatalogRewriteRow{
			{Kind: "youtube", Name: "www.youtube.com", Target: "restrict.youtube.com"},
			{Kind: "safe_search", Name: "www.google.com", Target: "forcesafesearch.google.com"},
			{Kind: "safe_search", Name: "www.bing.com", Target: "strict.bing.com"},
		},
	}
}

func TestCatalogRefHoldsEveryTableAndRewriteInOrder(t *testing.T) {
	ref, err := catalogRef(fullCatalogRow(7))
	if err != nil {
		t.Fatal(err)
	}
	if err := wire.ValidateCatalog(ref); err != nil {
		t.Fatalf("the validator refuses the reference: %v", err)
	}
	type tk struct {
		kind policyv1.TableKind
		wire uint32
		size uint64
	}
	want := []tk{
		{policyv1.TableKind_TABLE_KIND_FILTER, 1<<16 | 1, 10}, {policyv1.TableKind_TABLE_KIND_FILTER, 1<<16 | 2, 20}, {policyv1.TableKind_TABLE_KIND_FILTER, 3<<16 | 1, 30},
		{policyv1.TableKind_TABLE_KIND_SERVICE, 0, 60}, {policyv1.TableKind_TABLE_KIND_CATEGORY, 0, 70}, {policyv1.TableKind_TABLE_KIND_NO_REDIRECT, 0, 80},
	}
	if len(ref.Tables) != len(want) {
		t.Fatalf("%d tables", len(ref.Tables))
	}
	for i, w := range want {
		if g := (tk{ref.Tables[i].Kind, ref.Tables[i].WireId, ref.Tables[i].Size}); g != w {
			t.Errorf("table %d: %+v, want %+v", i, g, w)
		}
	}
	if ref.SysnamesVersion != sysnames.Version {
		t.Errorf("sysnames_version %d, want the binary's %d", ref.SysnamesVersion, sysnames.Version)
	}
	if len(ref.Locations) != 0 {
		t.Error("the compiler fills no locations (P4b 6.2)")
	}
	bing, _ := names.ParseUser("www.bing.com")
	google, _ := names.ParseUser("www.google.com")
	yt, _ := names.ParseUser("www.youtube.com")
	order := [][]byte{bing.Wire(), google.Wire(), yt.Wire()}
	if len(ref.Rewrites) != 3 {
		t.Fatalf("%d rewrites", len(ref.Rewrites))
	}
	for i, n := range order {
		if !bytes.Equal(ref.Rewrites[i].Name, n) {
			t.Errorf("rewrite %d is not by kind and name", i)
		}
	}
	if ref.Rewrites[2].Kind != policyv1.RewriteKind_REWRITE_KIND_YOUTUBE {
		t.Error("the YouTube rewrite is not last")
	}
	// The same rows in another order give the same reference: the entry must not change for a re-read.
	row := fullCatalogRow(7)
	row.Tables[0], row.Tables[2] = row.Tables[2], row.Tables[0]
	row.Files[0], row.Files[2] = row.Files[2], row.Files[0]
	row.Rewrites[0], row.Rewrites[2] = row.Rewrites[2], row.Rewrites[0]
	again, err := catalogRef(row)
	if err != nil || !proto.Equal(ref, again) {
		t.Fatalf("a different row order gives another reference: %v", err)
	}
}

func TestCatalogRefRefusesRowsItCannotWrite(t *testing.T) {
	for name, mut := range map[string]func(*store.CatalogVersionRow){
		"unknown file kind":    func(r *store.CatalogVersionRow) { r.Files[0].Kind = "geoip" },
		"unknown rewrite kind": func(r *store.CatalogVersionRow) { r.Rewrites[0].Kind = "bing" },
		"rewrite name":         func(r *store.CatalogVersionRow) { r.Rewrites[0].Name = "not a host name" },
		"rewrite target":       func(r *store.CatalogVersionRow) { r.Rewrites[0].Target = "" },
	} {
		row := fullCatalogRow(7)
		mut(row)
		if _, err := catalogRef(row); err == nil {
			t.Errorf("%s: the reference was built", name)
		}
	}
	// A target outside the closed list is the validator's, not the conversion's.
	row := fullCatalogRow(7)
	row.Rewrites[1].Target = "evil.example"
	ref, err := catalogRef(row)
	if err != nil || wire.ValidateCatalog(ref) == nil {
		t.Fatalf("a rewrite target outside the closed list was accepted: %v", err)
	}
}

func TestAFullCatalogMakesOneCatalogEntryAndAnotherReadMakesNone(t *testing.T) {
	e := newEnv(t, nil)
	e.tick(0)
	n := e.m.seqs()
	e.m.catalog = fullCatalogRow(7)
	e.settle()
	if e.m.seqs() != n+1 || e.entry(n+1).Class != commonv1.EntryClass_ENTRY_CLASS_CATALOG || len(e.entry(n+1).Catalog.Tables) != 6 || len(e.entry(n+1).Catalog.Rewrites) != 3 {
		t.Fatalf("the full catalog: %d new entries", e.m.seqs()-n)
	}
	e.settle()
	if e.m.seqs() != n+1 {
		t.Fatal("a second read of the same rows wrote another entry")
	}
	e.node()
}

func TestARefusedReferenceRaisesCatalogFailedAndKeepsTheOneInForce(t *testing.T) {
	e := newEnv(t, nil)
	e.m.catalog = fullCatalogRow(7)
	e.settle()
	n := e.m.seqs()
	bad := fullCatalogRow(8)
	bad.Rewrites[0].Name = "not a host name"
	e.m.catalog = bad
	e.settle()
	if e.m.seqs() != n || !e.m.hasAlert(ReasonCatalog) {
		t.Fatalf("%d new entries, alert %v", e.m.seqs()-n, e.m.hasAlert(ReasonCatalog))
	}
	if e.c.view.Catalog.CatalogVersion != 7 {
		t.Fatal("the reference in force was replaced")
	}
}

// catalogSeq is the seq of the newest entry that carries a catalog reference.
func catalogSeq(e *env) uint64 {
	var seq uint64
	for i := 1; i <= e.m.seqs(); i++ {
		if e.entry(i).Catalog != nil {
			seq = uint64(i)
		}
	}
	return seq
}

// swapBack is the answer of the store for a version that is current with a previous behind it: the previous becomes current.
func swapBack(e *env, prev *store.CatalogVersionRow) {
	e.m.onCompensate = func(bad int64) store.CatalogCompensation {
		e.m.catalog = prev
		return store.CompensationSwapped
	}
}

func TestTwoNodesFailingACatalogEntryBringTheRestoringEntry(t *testing.T) {
	e := newEnv(t, nil)
	v1, v2 := fullCatalogRow(1), fullCatalogRow(2)
	v2.Tables[0].Size = 31 // another reference, so that the swap back is a change
	e.m.catalog = v1
	e.settle()
	e.m.catalog = v2
	e.settle()
	seq := catalogSeq(e)
	if e.entry(int(seq)).Catalog.CatalogVersion != 2 {
		t.Fatal("version 2 was not carried")
	}
	n := e.m.seqs()
	swapBack(e, v1)
	// One node is not enough: the store's query only returns a seq that two nodes reported, so nothing is asked.
	e.settle()
	if len(e.m.compensated) != 0 || e.m.seqs() != n {
		t.Fatal("a compensation ran with no seq reported twice")
	}
	e.m.quarantined = []uint64{seq}
	e.settle()
	if len(e.m.compensated) != 1 || e.m.compensated[0] != 2 {
		t.Fatalf("compensated %v, want [2]", e.m.compensated)
	}
	if e.m.seqs() != n+1 || e.entry(n+1).Catalog == nil || e.entry(n+1).Catalog.CatalogVersion != 1 {
		t.Fatal("the entry that restores version 1 was not written in the same pass")
	}
	// The report is still there, and nothing is judged twice: no second compensation, no second entry.
	e.settle()
	if len(e.m.compensated) != 1 || e.m.seqs() != n+1 {
		t.Fatalf("the same report acted twice: %v, %d entries", e.m.compensated, e.m.seqs()-n)
	}
	e.node()
}

func TestAReportOnAPolicyEntryCompensatesNothing(t *testing.T) {
	e, _ := catalogEnv(t, false, false)
	e.m.catalog = fullCatalogRow(1)
	e.settle()
	var policy uint64
	for i := 1; i <= e.m.seqs(); i++ {
		if e.entry(i).Catalog == nil {
			policy = uint64(i)
		}
	}
	if policy == 0 {
		t.Fatal("no policy entry")
	}
	e.m.quarantined = []uint64{policy, 9999} // 9999 is an entry the log never had
	e.settle()
	if len(e.m.compensated) != 0 {
		t.Fatalf("compensated %v for a policy entry or an entry that is not in the log", e.m.compensated)
	}
}

func TestACompensationThatFailsIsTriedAgain(t *testing.T) {
	e := newEnv(t, nil)
	e.m.catalog = fullCatalogRow(1)
	e.settle()
	seq := catalogSeq(e)
	e.m.quarantined = []uint64{seq}
	calls := 0
	e.m.onCompensate = nil
	e.m.compensateErr = func() error {
		calls++
		if calls == 1 {
			return errors.New("the store failed")
		}
		return nil
	}
	e.settle()
	if calls < 2 {
		t.Fatalf("the compensation was asked %d times, want a retry after the failure", calls)
	}
	if calls != 2 {
		t.Fatalf("asked %d times: a judged seq must not be asked again", calls)
	}
}
