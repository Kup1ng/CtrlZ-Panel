package restore

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// TestStartKeepsTheAnchorInRestoreJSON (F1 of the C1R review): the --last anchor is part of the run, so a resume reads the same chain. Mutation: a Start that
// leaves State.Last empty fails the first assertion (the old code kept the anchor on the command line only).
func TestStartKeepsTheAnchorInRestoreJSON(t *testing.T) {
	r := newRunRig(t)
	r.cfg.Last = "3:" + strings.Repeat("a", 64)
	if _, err := r.cfg.Start(context.Background(), r.in, []string{"no-replay"}); err != nil {
		t.Fatal(err)
	}
	st, err := Load(Path(r.cfg.Ops))
	if err != nil || st.Last != r.cfg.Last {
		t.Fatalf("%+v %v", st, err)
	}
}

// TestCopyCatalogCutsAtTheAnchor (F2): the --repo catalog holds rows after the anchor (the reason the owner typed --last). The copy writes the verified rows
// only: the file that holds the anchor line is cut there, a later file is not copied, and the rows left out are counted. Without the cut the same files are
// refused, as before. Mutation: the old copyCatalog compared every row of every file with the verified lines and returned errCatalogChanged here, so the
// first assertion (err == nil) fails on it.
func TestCopyCatalogCutsAtTheAnchor(t *testing.T) {
	lines, rows := gapLines(t, 5)
	from := t.TempDir()
	wf(t, filepath.Join(from, "catalog-202611.jsonl"), rows[0]+rows[1], 0o640)
	wf(t, filepath.Join(from, "catalog-202612.jsonl"), rows[2]+rows[3], 0o640) // the anchor is row 3; row 4 is after it
	wf(t, filepath.Join(from, "catalog-202701.jsonl"), rows[4], 0o640)         // a whole file after the anchor
	verified := lines[:3]

	to := t.TempDir()
	n, dropped, err := copyCatalog(from, to, verified, true)
	if err != nil || n != 2 || dropped != 2 {
		t.Fatalf("copied %d, dropped %d, %v", n, dropped, err)
	}
	if b, _ := os.ReadFile(filepath.Join(to, "catalog-202612.jsonl")); string(b) != rows[2] {
		t.Fatalf("the cut file holds %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(to, "catalog-202611.jsonl")); string(b) != rows[0]+rows[1] {
		t.Fatalf("the whole file changed: %q", b)
	}
	if names, _ := catalog.ListFiles(to); len(names) != 2 {
		t.Fatalf("files %v", names)
	}
	if _, err := os.Lstat(filepath.Join(to, copyMarker)); err == nil {
		t.Fatal("the marker stays")
	}

	// Without the anchor the same files are a catalog that changed after the verification.
	other := t.TempDir()
	if n, _, err := copyCatalog(from, other, verified, false); err == nil || n != 0 {
		t.Fatalf("no cut: copied %d, %v", n, err)
	}
	if names, _ := catalog.ListFiles(other); len(names) != 0 {
		t.Fatalf("no cut wrote %v", names)
	}
	// Rows after the anchor are not parsed: a forged line that is garbage is left out like any other.
	junk := t.TempDir()
	wf(t, filepath.Join(junk, "catalog-202611.jsonl"), rows[0]+rows[1]+rows[2]+"{not json\n", 0o640)
	if _, d, err := copyCatalog(junk, t.TempDir(), verified, true); err != nil || d != 1 {
		t.Fatalf("junk after the anchor: %d %v", d, err)
	}
	// A cut does not excuse a row inside the verified part that differs, nor a chain shorter than the verified one.
	bad := t.TempDir()
	wf(t, filepath.Join(bad, "catalog-202611.jsonl"), rows[0]+strings.Replace(rows[1], `"reason":"test"`, `"reason":"edit"`, 1)+rows[2], 0o640)
	if _, _, err := copyCatalog(bad, t.TempDir(), verified, true); err == nil {
		t.Error("a changed verified row was copied")
	}
	short := t.TempDir()
	wf(t, filepath.Join(short, "catalog-202611.jsonl"), rows[0]+rows[1], 0o640)
	if _, _, err := copyCatalog(short, t.TempDir(), verified, true); err == nil {
		t.Error("a catalog shorter than the verified chain was copied")
	}
}

// TestPlaceSecretsCopiesTheCatalogUpToTheAnchor (F2, the path of step 4): Config.Last makes the copy cut, and the run prints how many rows were left out.
// Mutation: passing false for cut (the old call) stops step 4 with "the catalog could not be copied", as it did for every real use of --last with --repo.
func TestPlaceSecretsCopiesTheCatalogUpToTheAnchor(t *testing.T) {
	r := newRunRig(t)
	lines, rows := gapLines(t, 3)
	from, to := t.TempDir(), t.TempDir()
	wf(t, filepath.Join(from, "catalog-202611.jsonl"), rows[0]+rows[1], 0o640)
	wf(t, filepath.Join(from, "catalog-202612.jsonl"), rows[2], 0o640)
	forged := rows[2] // a fourth row, whatever it says
	wf(t, filepath.Join(from, "catalog-202701.jsonl"), forged, 0o640)
	var out bytes.Buffer
	cfg := r.cfg
	cfg.Host = &secretsFake{fakeHost: r.host}
	cfg.Repo, cfg.ServerRepo, cfg.Out = from, to, &out
	cfg.Last = "3:" + strings.Repeat("b", 64)
	st := State{StartedAt: "2026-12-01T10:00:00Z", Step: 3, Flags: []string{"no-replay", "secrets"}}
	if err := Save(Path(cfg.Ops), st); err != nil {
		t.Fatal(err)
	}
	if err := cfg.placeSecrets(context.Background(), &st, lines); err != nil {
		t.Fatalf("step 4: %v", err)
	}
	if names, _ := catalog.ListFiles(to); len(names) != 2 {
		t.Fatalf("copied %v", names)
	}
	if !strings.Contains(out.String(), "1 rows after it were left out") {
		t.Fatalf("output %q", out.String())
	}
}

// TestCopyCatalogIgnoresATornTail (C1R-SEC-r1-4): the last line of the newest file has no newline, a write that was cut. catalog.Verify takes the chain without it, so
// the copy must too: it is neither an unverified row (the old code compared it and stopped step 4 with "changed after the verification", on every resume) nor copied
// to the server. In a file that is not the newest it is a change. Mutation: the old trimToVerified counts the torn text as a row.
func TestCopyCatalogIgnoresATornTail(t *testing.T) {
	lines, rows := gapLines(t, 4)
	for _, cut := range []bool{false, true} {
		from := t.TempDir()
		wf(t, filepath.Join(from, "catalog-202611.jsonl"), rows[0]+rows[1], 0o640)
		torn := rows[2][:len(rows[2])/2] // half a row, no newline
		verified := lines[:2]
		wf(t, filepath.Join(from, "catalog-202612.jsonl"), torn, 0o640)
		to := t.TempDir()
		n, _, err := copyCatalog(from, to, verified, cut)
		if err != nil || n != 1 {
			t.Fatalf("cut=%v: copied %d, %v", cut, n, err)
		}
		if names, _ := catalog.ListFiles(to); len(names) != 1 {
			t.Fatalf("cut=%v: the file that holds only torn text was copied: %v", cut, names)
		}
		// The torn tail after a whole row of the same file: the row is kept, the text is not.
		from2 := t.TempDir()
		wf(t, filepath.Join(from2, "catalog-202611.jsonl"), rows[0]+rows[1]+torn, 0o640)
		to2 := t.TempDir()
		if n, _, err := copyCatalog(from2, to2, verified, cut); err != nil || n != 1 {
			t.Fatalf("cut=%v: torn after rows: copied %d, %v", cut, n, err)
		}
		if b, _ := os.ReadFile(filepath.Join(to2, "catalog-202611.jsonl")); string(b) != rows[0]+rows[1] {
			t.Fatalf("cut=%v: the copy holds %q", cut, b)
		}
	}
	// A torn line in a file that is not the newest is a change, whatever the cut.
	mid := t.TempDir()
	wf(t, filepath.Join(mid, "catalog-202611.jsonl"), rows[0]+rows[1][:10], 0o640)
	wf(t, filepath.Join(mid, "catalog-202612.jsonl"), rows[2], 0o640)
	if _, _, err := copyCatalog(mid, t.TempDir(), lines[:3], true); err == nil {
		t.Error("a torn line in the middle was copied")
	}
}

// TestHoldsOwnCatalog (C1R-SEC-r1-3): the server repository the writer appends to has a chain of its own when it has monthly files and no copy marker; a missing or
// empty directory, and a half-made copy, do not.
func TestHoldsOwnCatalog(t *testing.T) {
	if own, err := HoldsOwnCatalog(filepath.Join(t.TempDir(), "missing")); own || err != nil {
		t.Fatalf("missing: %v %v", own, err)
	}
	d := t.TempDir()
	if own, err := HoldsOwnCatalog(d); own || err != nil {
		t.Fatalf("empty: %v %v", own, err)
	}
	wf(t, filepath.Join(d, "catalog-202612.jsonl"), "x\n", 0o640)
	if own, err := HoldsOwnCatalog(d); !own || err != nil {
		t.Fatalf("a chain: %v %v", own, err)
	}
	wf(t, filepath.Join(d, copyMarker), "catalog-202612.jsonl\n", 0o640)
	if own, err := HoldsOwnCatalog(d); own || err != nil {
		t.Fatalf("a half-made copy: %v %v", own, err)
	}
}
