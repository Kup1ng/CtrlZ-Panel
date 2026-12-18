//go:build linux

package geoip

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A directory the worker writes can change the name between the check and the open. The reader
// must map the descriptor that was checked, so whatever the name becomes (a FIFO, whose open would
// never return, or another file) changes nothing. The test swaps in a different valid file and
// looks at the answer: a second open by name would give CA, and one by name onto a FIFO would hang.
func TestTheCheckedDescriptorIsTheOneMapped(t *testing.T) {
	dir := t.TempDir()
	us := put(t, dir, KindCountry, dbSpec{typ: "DBIP-Country-Lite", nets: []netRec{{"8.8.8.0/24", countryRec("US")}}}.bytes(t))
	name := FileName(KindCountry, us)
	other := filepath.Join(dir, "other.mmdb")
	if err := os.WriteFile(other, dbSpec{typ: "DBIP-Country-Lite", nets: []netRec{{"8.8.8.0/24", countryRec("CA")}}}.bytes(t), 0o644); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	swap := func() {
		if err := os.Rename(other, filepath.Join(dir, name)); err != nil {
			t.Error(err)
		}
	}
	var got Info
	within(t, 10*time.Second, func() {
		rd, err := openMMDBAfterCheck(root, dir, name, swap)
		if err != nil {
			t.Error(err)
			return
		}
		defer rd.Close()
		got = lookup(nil, rd.Reader, nil, pfx("8.8.8.0/24"))
	})
	if got.Country != "US" {
		t.Fatalf("the reader mapped the swapped name, not the checked file: %+v", got)
	}
}

// A file truncated in place under a live mapping is a SIGBUS on the next read. The lookup must
// answer "unknown" and not end the process.
func TestALookupOnATruncatedMappingIsUnknownAndDoesNotCrash(t *testing.T) {
	dir := t.TempDir()
	h := put(t, dir, KindCountry, dbSpec{typ: "DBIP-Country-Lite", nets: []netRec{{"8.8.8.0/24", countryRec("US")}}}.bytes(t))
	name := FileName(KindCountry, h)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	rd, err := openMMDB(root, dir, name)
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()
	if lookup(nil, rd.Reader, nil, pfx("8.8.8.0/24")).Country != "US" {
		t.Fatal("the file does not answer before it is truncated")
	}
	if err := os.Truncate(filepath.Join(dir, name), 0); err != nil {
		t.Fatal(err)
	}
	if got := lookup(nil, rd.Reader, nil, pfx("8.8.8.0/24")); got != (Info{}) {
		t.Fatalf("a truncated mapping answered: %+v", got)
	}
}

// The size the descriptor had at the check is the size that is mapped: a file the worker grows in
// place after the check is not mapped at its new length (the library's own Open would stat it
// again and map whatever it found, however large).
func TestAFileGrownAfterTheCheckIsMappedAtTheCheckedSize(t *testing.T) {
	dir := t.TempDir()
	h := put(t, dir, KindCountry, dbSpec{typ: "DBIP-Country-Lite", nets: []netRec{{"8.8.8.0/24", countryRec("US")}}}.bytes(t))
	name := FileName(KindCountry, h)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	grow := func() {
		if err := os.Truncate(filepath.Join(dir, name), 64<<20); err != nil {
			t.Error(err)
		}
	}
	var got Info
	within(t, 10*time.Second, func() {
		rd, err := openMMDBAfterCheck(root, dir, name, grow)
		if err != nil {
			t.Error(err)
			return
		}
		defer rd.Close()
		got = lookup(nil, rd.Reader, nil, pfx("8.8.8.0/24"))
	})
	if got.Country != "US" {
		t.Fatalf("a file grown after the check was refused or misread: %+v", got)
	}
}
