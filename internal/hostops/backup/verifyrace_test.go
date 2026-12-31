package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// hookLock is the catalog lock with a look at the moment it is taken.
type hookLock struct {
	inner  catalog.Locker
	onLock func()
}

func (h *hookLock) Lock(ctx context.Context) (func(), error) {
	unlock, err := h.inner.Lock(ctx)
	if err == nil && h.onLock != nil {
		h.onLock()
	}
	return unlock, err
}

// plant puts a file into the object tree as a writer's rename would.
func (r *rig) plant(rel string) {
	r.t.Helper()
	p := filepath.Join(r.env.Paths.Repo, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("an object"), 0o640); err != nil {
		r.t.Fatal(err)
	}
}

// besideRig is a repository with one archived segment, and a second one that a `wal` run archives while a verify is going.
func besideRig(t *testing.T) *rig {
	t.Helper()
	r := newRig(t)
	r.queue(seg3, "first")
	if _, err := r.env.WALRun(testCtx()); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *rig) archiveBeside(name string) func() {
	return func() {
		r.queue(name, "beside")
		if _, err := r.env.WALRun(testCtx()); err != nil {
			r.t.Fatal(err)
		}
	}
}

// Verify hashes for longer than the minute between two `wal` runs, so a segment lands between its read of the catalog and its look at the
// objects. That is no problem, while a file that really has no line still is one (BACKUPFIX-C3-1).
//
// Mutation: judging the object tree against the first read only (no second read). Also: the second read forgiving every candidate.
func TestVerifyBesideAWALRunReportsOnlyWhatHasNoLine(t *testing.T) {
	r := besideRig(t)
	before := r.verify()
	r.env.AfterCatalogRead = r.archiveBeside(seg4)
	rep := r.verify()
	if !rep.OK() {
		t.Fatalf("a segment archived during verify: %v", rep.Problems)
	}
	// The new object is held against its new line; the chain the caller plans with is the one that was read first.
	if rep.Objects != before.Objects+1 || rep.Lines != before.Lines || rep.Rehashed != before.Rehashed+1 {
		t.Fatalf("report %+v, before %+v", rep, before)
	}

	stray := "wal/00000001/00000001000000000000000F.zst.age"
	r.env.AfterCatalogRead = func() {
		r.archiveBeside("000000010000000000000005")()
		r.plant(stray)
	}
	rep = r.verify()
	if len(rep.Problems) != 1 || rep.Problems[0] != noLineProblem+stray {
		t.Fatalf("problems: %v", rep.Problems)
	}
}

// With --last nothing after the anchor is trusted, also in the second read: the segment that lands during verify is counted and left.
//
// Mutation: the second read made without the anchor.
func TestVerifyWithAnAnchorDoesNotTrustALineThatLandsDuringIt(t *testing.T) {
	r := besideRig(t)
	files, err := catalog.ReadFiles(r.env.Paths.Repo)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := catalog.Verify(files, r.keys, nil)
	if err != nil {
		t.Fatal(err)
	}
	line, hash, _ := chain.Last()
	r.env.AfterCatalogRead = r.archiveBeside(seg4)
	rep, err := r.env.Verify(testCtx(), r.keys, &catalog.Anchor{N: line.N, Hash: hash}, true)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK() || rep.AfterAnchor != 1 || rep.Objects != 1 {
		t.Fatalf("report %+v", rep)
	}
}

// An object can have its name and not yet its line when verify looks: its writer holds the catalog lock. The second read waits for that
// lock, so it reads after the writer has finished.
//
// Mutation: reading the catalog the second time without the lock, or before taking it.
func TestVerifyReadsAgainUnderTheCatalogLock(t *testing.T) {
	r := besideRig(t)
	rel := "wal/00000001/" + seg4 + ".zst.age"
	lock := &hookLock{inner: r.env.Lock}
	r.env.Lock = lock
	r.env.AfterCatalogRead = func() {
		r.plant(rel)
		sum, err := fileSHA256(filepath.Join(r.env.Paths.Repo, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		// The writer that was holding the lock: its line is there by the time the lock is given to verify.
		lock.onLock = func() {
			lock.onLock = nil
			w, err := r.env.writer()
			if err != nil {
				t.Fatal(err)
			}
			w.Lock = &mutexLock{}
			if _, err := w.Append(testCtx(), catalog.Line{
				Kind: catalog.KindWAL, Name: seg4 + ".zst.age", Size: int64(len("an object")), SHA256: sum,
				SysID: testSys, Rcpt: r.lines()[len(r.lines())-1].Rcpt, Timeline: 1, Plain: sum,
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if rep := r.verify(); !rep.OK() {
		t.Fatalf("problems: %v", rep.Problems)
	}
}

// A catalog that no longer holds the line that was read first is not asked about a file without a line.
//
// Mutation: taking whatever the second read returns.
func TestVerifyRefusesACatalogThatChangedUnderIt(t *testing.T) {
	r := besideRig(t)
	r.env.AfterCatalogRead = func() {
		names, err := catalog.ListFiles(r.env.Paths.Repo)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(r.env.Paths.Repo, names[len(names)-1])
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		rows := strings.SplitAfter(string(b), "\n")
		if err := os.WriteFile(p, []byte(strings.Join(rows[:len(rows)-2], "")), 0o640); err != nil {
			t.Fatal(err)
		}
		r.plant("wal/00000001/00000001000000000000000F.zst.age")
	}
	if _, err := r.env.Verify(testCtx(), r.keys, nil, false); !errors.Is(err, ErrCatalogChanged) {
		t.Fatalf("err %v", err)
	}
}

// What the second read rests on: every writer of an object gives it its name inside the catalog transaction that writes its line. So at
// no moment at which the lock can be taken does the tree hold an object that has no line.
//
// Mutation: any writer (wal, history, secrets, base, ClickHouse) renaming its object before it takes the catalog lock.
func TestNoObjectHasItsNameBeforeItsWriterHoldsTheCatalogLock(t *testing.T) {
	r, _ := chRig(t)
	secrets := filepath.Join(filepath.Dir(r.env.Paths.Repo), "secrets")
	if err := os.MkdirAll(secrets, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secrets, "pg_admin_password"), []byte("pw"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.env.Paths.SecretsDir = secrets
	writing := ""
	r.env.Lock = &hookLock{inner: r.env.Lock, onLock: func() {
		named := map[string]bool{}
		for _, l := range r.lines() {
			if l.Kind.HasObject() {
				named[catalog.ObjectPath(l)] = true
			}
		}
		for _, p := range r.env.treeObjects() {
			if !named[p] {
				t.Errorf("%s: %s has its name and no line when the lock is taken", writing, p)
			}
		}
	}}
	for _, w := range []struct {
		name string
		kind catalog.Kind
		run  func() error
	}{
		{"wal", catalog.KindWAL, func() error { r.queue(seg3, "x"); _, err := r.env.WALRun(testCtx()); return err }},
		{"history", catalog.KindWAL, func() error { return r.env.ArchiveHistory(testCtx(), history5, []byte(historyText5)) }},
		{"secrets", catalog.KindSecrets, func() error { _, err := r.env.SecretsRun(testCtx(), true); return err }},
		{"base", catalog.KindBase, func() error { _, err := r.env.BaseRun(testCtx()); return err }},
		{"clickhouse", catalog.KindClickHouse, func() error { _, err := r.env.CHRun(testCtx()); return err }},
	} {
		writing = w.name
		n := len(r.lineKinds(w.kind))
		if err := w.run(); err != nil {
			t.Fatalf("%s: %v", w.name, err)
		}
		if len(r.lineKinds(w.kind)) != n+1 {
			t.Fatalf("%s wrote no line, so it proved nothing", w.name)
		}
	}
	if rep := r.verify(); !rep.OK() {
		t.Fatalf("problems: %v", rep.Problems)
	}
}
