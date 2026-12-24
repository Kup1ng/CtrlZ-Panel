package preview

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/compiler"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// openSet opens a set and releases it when the test ends. A refusal must come with neither.
func openSet(t *testing.T, c FileCatalog, cur store.CatalogVersionRow, wires []uint32) (*policy.CatalogSet, error) {
	t.Helper()
	set, release, err := c.Open(context.Background(), cur, wires)
	switch {
	case err == nil:
		t.Cleanup(release)
	case set != nil || release != nil:
		t.Errorf("a refusal came with a set %v or a release %v", set != nil, release != nil)
	}
	return set, err
}

// artsIn is a store of table files in a directory of its own, with the directory.
func artsIn(t *testing.T) (*compiler.DirArtifacts, string) {
	t.Helper()
	// Resolved, so that a test which looks for the path in /proc/self/maps looks for the path the kernel prints.
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	arts, err := compiler.NewDirArtifacts(dir)
	if err != nil {
		t.Fatal(err)
	}
	return arts, dir
}

// adsVersion is a version of the two modes of the filter `ads` of maps(), with what fakeCatalog holds, as files.
func adsVersion(t *testing.T, arts *compiler.DirArtifacts) (cur store.CatalogVersionRow, total int64) {
	t.Helper()
	relaxed, n1 := tableFile(t, arts, 1, 1, "ads.example")
	strict, n2 := tableFile(t, arts, 1, 2, "ads.example", "track.example")
	return store.CatalogVersionRow{Version: 7, Tables: []store.CatalogTableRow{relaxed, strict}}, int64(n1 + n2)
}

// fileRunner is a runner that judges with real table files, and a reader whose groups ask the one profile.
func fileRunner(t *testing.T, rd Reader, c CatalogSource) *Runner {
	t.Helper()
	src := &fakeProfiles{byID: map[uuid.UUID]*compiler.ProfileData{profileP: profile(profileP, ads("relaxed"))}}
	return &Runner{cfg: Config{Reader: rd, Catalog: c}, profiles: src}
}

// TestEveryChoiceOfTheRealCatalogueFitsTheBound: the most one preview can open is every mode of every filter with the two list
// tables. The fourth real data run (docs/realdata-2026-12-24) measured 220,323,136 bytes of distinct mode tables, and the lists add
// about 1.5 MB. The bound keeps twice that, and it holds New Domains at the hard stop the registry allows it (a revision above
// expect_modes.max is held) beside every other filter at twice its size. Catches: the old bound of 128 MiB, and a registry that
// lets New Domains grow past what a preview can open.
func TestEveryChoiceOfTheRealCatalogueFitsTheBound(t *testing.T) {
	const (
		modeTables = 220_323_136
		listTables = 1_520_880
		newDomains = 126_412_464 + 33_720_264
		// A filter entry is a key of 8 bytes and its share of the offsets: 9.3 bytes on New Domains in both real tables.
		entryBytes = 10
	)
	if MaxCatalogBytes < 2*(modeTables+listTables) {
		t.Errorf("the bound %d is not twice the real catalogue %d", MaxCatalogBytes, modeTables+listTables)
	}
	reg, err := source.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	nrd, ok := reg.Get("hagezi-nrd")
	if !ok || len(nrd.ExpectModes) != 2 {
		t.Fatalf("the source of New Domains states %d modes", len(nrd.ExpectModes))
	}
	var atStop int64
	for _, e := range nrd.ExpectModes {
		atStop += int64(e.Max) * entryBytes
	}
	if need := atStop + 2*(modeTables-newDomains) + listTables; int64(MaxCatalogBytes) < need {
		t.Errorf("the bound %d does not hold New Domains at its hard stop beside the others grown twice: %d", MaxCatalogBytes, need)
	}
	// A damaged version must still not map without limit: under the cap of one table file.
	if MaxCatalogBytes >= gtable.MaxSize {
		t.Errorf("the bound %d lets one table of the largest size through", MaxCatalogBytes)
	}
}

// TestAPreviewOverRealFilesJudgesRight: the whole job over table files (mapped on Linux), with the bound at the sum of the files.
// Catches: a table read from the wrong mapping or for the wrong wire, and a set that stops fitting a bound it is exactly at.
func TestAPreviewOverRealFilesJudgesRight(t *testing.T) {
	arts, _ := artsIn(t)
	cur, total := adsVersion(t, arts)
	rd := &fakeReader{acc: access(), groups: []analytics.PreviewName{
		group("track.example", 100, profileP, uuid.Nil), group("ads.example", 50, profileP, uuid.Nil), group("clean.example", 20, profileP, uuid.Nil),
	}}
	r := fileRunner(t, rd, FileCatalog{Artifacts: arts, MaxBytes: total})
	res, err := r.judgeAll(context.Background(), uuid.New(), job("relaxed", "strict"), cur)
	if err != nil {
		t.Fatal(err)
	}
	if res.Changed != 1 || len(res.Items) != 1 || res.Items[0].Name != "track.example" || res.Items[0].After.Action != "block" {
		t.Fatalf("%+v", res)
	}
	r = fileRunner(t, rd, FileCatalog{Artifacts: arts, MaxBytes: total - 1})
	if _, err := r.judgeAll(context.Background(), uuid.New(), job("relaxed", "strict"), cur); !errors.Is(err, ErrCatalogTooLarge) {
		t.Fatalf("one byte over the bound: %v", err)
	}
}

// TestAFileTwoModesNameIsCountedOnce: two modes made of the same list are one file (hagezi-pro and the balanced mode of the ads
// filter in the real catalogue). It is mapped once, so it counts once, and both wires judge with it. Catches: the sum taken over the
// rows instead of the files, and a second wire left without its table.
func TestAFileTwoModesNameIsCountedOnce(t *testing.T) {
	arts, _ := artsIn(t)
	a, n := tableFile(t, arts, 1, 1, "ads.example")
	b := a
	b.FilterWire = 2
	cur := store.CatalogVersionRow{Version: 7, Tables: []store.CatalogTableRow{a, b}}
	wires := []uint32{policy.FilterWire(1, 1), policy.FilterWire(2, 1)}
	set, err := openSet(t, FileCatalog{Artifacts: arts, MaxBytes: int64(n)}, cur, wires)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range wires {
		if set.Cat.Filters[w] == nil || set.Cat.Filters[w].Count() != 1 {
			t.Errorf("wire %#x has no table", w)
		}
	}
}

// TestADamagedTableIsRefusedByItsHash: the file under a hash holds other bytes that are a sound table of the same version and kind,
// so only the hash can tell. Catches: a mapping used without the check against the hash the version names.
func TestADamagedTableIsRefusedByItsHash(t *testing.T) {
	arts, dir := artsIn(t)
	cur, _ := adsVersion(t, arts)
	wires := []uint32{policy.FilterWire(1, 1), policy.FilterWire(1, 2)}
	n := names.MustString("other.example")
	other, err := (&gtable.Builder{Kind: gtable.KindFilter, CatalogVersion: 7, Key: testKey,
		Entries: []gtable.Entry{{Name: append([]byte(nil), n.Wire()...)}}}).Build()
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(other); string(sum[:]) == string(cur.Tables[1].Hash) {
		t.Fatal("the other table is the same table")
	}
	if err := os.WriteFile(filepath.Join(dir, hex.EncodeToString(cur.Tables[1].Hash)), other, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := openSet(t, FileCatalog{Artifacts: arts}, cur, wires); !errors.Is(err, ErrCatalog) || errors.Is(err, ErrCatalogTooLarge) {
		t.Fatalf("a damaged table: %v", err)
	}
	// An empty file has nothing to map and is as damaged.
	if err := os.WriteFile(filepath.Join(dir, hex.EncodeToString(cur.Tables[1].Hash)), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := openSet(t, FileCatalog{Artifacts: arts}, cur, wires); !errors.Is(err, ErrCatalog) {
		t.Fatalf("an empty table: %v", err)
	}
}

// watchingReader is a reader that looks at the job while the job reads the log, and fails or panics where a case says.
type watchingReader struct {
	fakeReader
	during                 func(where string)
	panics                 bool
	seriesErr, coverageErr error
	cancel                 context.CancelFunc
}

func (w *watchingReader) look(where string) {
	if w.during != nil {
		w.during(where)
	}
}

func (w *watchingReader) Names(ctx context.Context, tenant uuid.UUID, acc analytics.Access, p uuid.UUID, from, to time.Time, withSource bool, emit func(analytics.PreviewName) error) (bool, error) {
	w.look("names")
	return w.fakeReader.Names(ctx, tenant, acc, p, from, to, withSource, func(x analytics.PreviewName) error {
		if err := emit(x); err != nil {
			return err
		}
		w.look("judged")
		if w.panics {
			panic("the reader")
		}
		if w.cancel != nil {
			w.cancel()
			return ctx.Err()
		}
		return nil
	})
}

func (w *watchingReader) Series(context.Context, uuid.UUID, analytics.Access, uuid.UUID, []string, time.Time, time.Time) ([]analytics.SeriesPoint, error) {
	w.look("series")
	return nil, w.seriesErr
}

func (w *watchingReader) Coverage(context.Context, uuid.UUID, analytics.Access, uuid.UUID, time.Time, time.Time) (analytics.Coverage, error) {
	w.look("coverage")
	return analytics.Coverage{}, w.coverageErr
}

// jobEnds are the ways a job that has opened its tables ends.
func jobEnds() map[string]func(*watchingReader) {
	return map[string]func(*watchingReader){
		"done":           func(*watchingReader) {},
		"the log fails":  func(w *watchingReader) { w.namesErr = analytics.ErrUnavailable },
		"cancelled":      func(w *watchingReader) { w.cancel = func() {} },
		"the series":     func(w *watchingReader) { w.seriesErr = analytics.ErrUnavailable },
		"the coverage":   func(w *watchingReader) { w.coverageErr = analytics.ErrUnavailable },
		"a panic midway": func(w *watchingReader) { w.panics = true },
	}
}

// runToEnd runs one job over the reader made to end in the way of `end`, and reports whether it panicked. A job that is cancelled
// is cancelled from inside its reader, as River cancels a job that is running.
func runToEnd(t *testing.T, end func(*watchingReader), during func(string), c CatalogSource, cur store.CatalogVersionRow) (panicked bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rd := &watchingReader{during: during}
	rd.acc = access()
	rd.groups = []analytics.PreviewName{group("track.example", 2, profileP, uuid.Nil), group("ads.example", 1, profileP, uuid.Nil)}
	end(rd)
	if rd.cancel != nil {
		rd.cancel = cancel
	}
	r := fileRunner(t, rd, c)
	defer func() { panicked = recover() != nil }()
	_, _ = r.judgeAll(ctx, uuid.New(), job("relaxed", "strict"), cur)
	return false
}

// TestTheSetIsReleasedOnceAfterTheLastJudgement: on every end of a job, and not before the last read of the log, during which names
// are judged. Catches: a release on the path of success alone, a release right after Open, and a release twice.
func TestTheSetIsReleasedOnceAfterTheLastJudgement(t *testing.T) {
	for name, end := range jobEnds() {
		cat := &fakeCatalog{t: t}
		looked := 0
		panicked := runToEnd(t, end, func(where string) {
			looked++
			if cat.released != 0 {
				t.Errorf("%s: the set was released before %s", name, where)
			}
		}, cat, store.CatalogVersionRow{Version: 7})
		if panicked != (name == "a panic midway") {
			t.Errorf("%s: panicked %v", name, panicked)
		}
		if cat.opened != 1 || cat.released != 1 || looked == 0 {
			t.Errorf("%s: opened %d, released %d, looked %d times", name, cat.opened, cat.released, looked)
		}
	}
}

// TestATableHandsOutNoReferenceIntoItsBytes: a job ends its mappings when it returns, so nothing that lives longer may alias a
// table. The one thing that holds the bytes is the Table itself, which is local to the job; this holds that its methods give out
// numbers only, so neither the set over it nor a Result can keep a string or a slice of a mapping. Catches: an accessor of
// shared/gtable that returns a slice, a string or a pointer, or hands one to a callback, and an exported field.
func TestATableHandsOutNoReferenceIntoItsBytes(t *testing.T) {
	var refers func(reflect.Type) bool
	refers = func(ty reflect.Type) bool {
		switch ty.Kind() {
		case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
			reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			return false
		case reflect.Array:
			return refers(ty.Elem())
		}
		return true
	}
	typ := reflect.TypeOf(&gtable.Table{})
	if typ.NumMethod() == 0 {
		t.Fatal("no method was looked at")
	}
	for i := range typ.NumMethod() {
		m := typ.Method(i)
		for j := range m.Type.NumOut() {
			if refers(m.Type.Out(j)) {
				t.Errorf("%s returns %s", m.Name, m.Type.Out(j))
			}
		}
		// The first input is the table itself.
		for j := 1; j < m.Type.NumIn(); j++ {
			if in := m.Type.In(j); in.Kind() == reflect.Func {
				for k := range in.NumIn() {
					if refers(in.In(k)) {
						t.Errorf("%s hands %s to a callback", m.Name, in.In(k))
					}
				}
			}
		}
	}
	for i := range typ.Elem().NumField() {
		if f := typ.Elem().Field(i); f.IsExported() {
			t.Errorf("the field %s is exported", f.Name)
		}
	}
}

// putBytes stores a file and returns its hash.
func putBytes(t *testing.T, arts *compiler.DirArtifacts, data []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(data)
	if err := arts.Put(sum[:], data); err != nil {
		t.Fatal(err)
	}
	return sum[:]
}
