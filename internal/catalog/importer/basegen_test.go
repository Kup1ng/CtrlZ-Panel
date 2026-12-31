package importer

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/fstest"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/basegen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/offline"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// The four bases of real size the VM lab rehearses the first catalogue night with (basegen), taken through the importer and the
// build in the order the scenario gives them, over the rows a panel is seeded with and with the floors on. What each does here is
// what the lab's steps expect of the real panel; base.Judge alone cannot say it, since holding a later base, accepting it and
// refusing a build are the importer's. The database is the stand-in of this package: the scenario on GitHub shows the same on
// Postgres.
//
// Mutations that fail it: a First the importer holds or cannot release; a Held that is taken without a person; a Second that does
// not build once accepted; a BuildFail whose service the build drops or takes, so that accepting it releases a version.
func TestTheMadeBasesOfRealSizeGetTheirAnswers(t *testing.T) {
	ctx := context.Background()
	reg, err := source.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	db := seededFakeDB(t, appclock.Now())
	disk, err := OpenDisk(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = disk.Close() })
	c, err := New(Config{DB: db, Reg: reg, Disk: disk, Now: appclock.Now})
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, db: db, cat: c, reg: reg}

	seen := map[uuid.UUID]bool{}
	// take brings one variant in as a bundle does and returns the base revision it left held, if it left one.
	take := func(v basegen.Variant) (updates.Result, *fakeRev) {
		t.Helper()
		made, err := basegen.Build(basegen.Options{Variant: v, Suffix: "vmlab-faults.com",
			Seed: os.DirFS(filepath.Join("..", "..", "..", "migrations", "seed")), Now: appclock.Now()})
		if err != nil {
			t.Fatal(err)
		}
		files := fstest.MapFS{}
		for name, body := range made.Files {
			files[name] = &fstest.MapFile{Data: body}
		}
		in := filepath.Join(t.TempDir(), "in")
		if _, err := (offline.Fetch{
			Check: offline.Check{Class: source.ClassServices, Registry: reg, Now: appclock.Now, BaseOnly: true},
			Out:   in, Base: files,
		}).Run(ctx); err != nil {
			t.Fatalf("%s: the directory of the base: %v", v, err)
		}
		res, err := c.Importer(source.ClassServices).Import(ctx, os.DirFS(in), &signv1.Manifest{CreatedAt: appclock.Now().Unix()}, updates.OriginCLI)
		if err != nil {
			t.Fatalf("%s: import: %v", v, err)
		}
		for _, rev := range db.revs {
			if rev.SourceID == sourceBase && rev.State == revHeld && !seen[rev.ID] {
				seen[rev.ID] = true
				return res, rev
			}
		}
		return res, nil
	}
	lines := func(rev *fakeRev) []string {
		t.Helper()
		var s struct {
			FailedLines []string `json:"failed_lines"`
		}
		if err := json.Unmarshal(rev.Sample, &s); err != nil {
			t.Fatal(err)
		}
		return s.FailedLines
	}

	res, held := take(basegen.First)
	first := currentOf(db)
	if res.Outcome() != updates.OutcomeActivated || held != nil || first == 0 {
		t.Fatalf("first: outcome %v, held %v, current %d, failed lines %v", res.Outcome(), held != nil, first, failedLines(db))
	}

	if _, held = take(basegen.Held); held == nil || !slices.Equal(lines(held), []string{"S1"}) || currentOf(db) != first {
		t.Fatalf("held: revision %+v, current %d", held, currentOf(db))
	}

	_, held = take(basegen.Second)
	if held == nil || len(lines(held)) != 0 || currentOf(db) != first {
		t.Fatalf("second: it is not held for a person alone: %+v", held)
	}
	if code, err := r.cat.decideRevision(ctx, ReqAccept, held.ID, uuid.New()); err != nil || code != "" {
		t.Fatalf("second: accept: %q %v, failed lines %v", code, err, failedLines(db))
	}
	second := currentOf(db)
	if second <= first {
		t.Fatalf("second: accepted and no newer version: %d after %d", second, first)
	}

	_, held = take(basegen.BuildFail)
	if held == nil || !slices.Equal(lines(held), []string{"S1"}) {
		t.Fatalf("buildfail: it is not held on S1: %+v", held)
	}
	code, err := r.cat.decideRevision(ctx, ReqAccept, held.ID, uuid.New())
	if code != errBuildFailed || currentOf(db) != second || !r.buildFailedOpen() {
		t.Fatalf("buildfail: accept answered %q %v, current %d (was %d), alert open %v", code, err, currentOf(db), second, r.buildFailedOpen())
	}
}
