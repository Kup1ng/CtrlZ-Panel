package backup

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// ReadGrown is what lets a restore trust its second read of the catalog (9.6 step 6): the chain may only have grown, and an anchor still
// cuts it.
//
// Mutations: ReadGrown without its `continues` check (the shortened and the replaced chain are accepted); the anchor not passed on.
func TestReadGrownAcceptsOnlyTheSameChainGrown(t *testing.T) {
	r := besideRig(t)
	first := r.verify().Chain
	newest := func() (string, []byte) {
		t.Helper()
		names, err := catalog.ListFiles(r.env.Paths.Repo)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(r.env.Paths.Repo, filepath.Base(names[len(names)-1]))
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return p, b
	}
	// cut takes the newest line away.
	cut := func() {
		t.Helper()
		p, b := newest()
		b = b[:bytes.LastIndexByte(b[:len(b)-1], '\n')+1]
		if err := os.WriteFile(p, b, 0o640); err != nil {
			t.Fatal(err)
		}
	}

	r.archiveBeside(seg4)()
	grown, err := r.env.ReadGrown(testCtx(), r.keys, nil, first)
	if err != nil || len(grown.Lines) != len(first.Lines)+1 {
		t.Fatalf("a grown chain: %v", err)
	}

	line, hash, _ := first.Last()
	anchored, err := r.env.ReadGrown(testCtx(), r.keys, &catalog.Anchor{N: line.N, Hash: hash}, first)
	if err != nil || len(anchored.Lines) != len(first.Lines) || anchored.Ignored != 1 {
		t.Fatalf("with an anchor: %v, %+v", err, anchored)
	}

	// Another line in the place of the newest one that was read: signed by the same key, and not the same chain.
	cut()
	r.now = r.now.Add(1e9)
	r.archiveBeside("000000010000000000000005")()
	if _, err := r.env.ReadGrown(testCtx(), r.keys, nil, grown); !errors.Is(err, ErrCatalogChanged) {
		t.Fatalf("a replaced chain: %v", err)
	}
	cut()
	if _, err := r.env.ReadGrown(testCtx(), r.keys, nil, grown); !errors.Is(err, ErrCatalogChanged) {
		t.Fatalf("a shortened chain: %v", err)
	}
}
