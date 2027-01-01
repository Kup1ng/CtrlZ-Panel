package backup

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

var planNow = time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)

func ago(d time.Duration) time.Time { return planNow.Add(-d) }

func day(n int) time.Duration { return time.Duration(n) * 24 * time.Hour }

var seq int

func baseAt(end time.Time, tl int, start, endLSN string) catalog.Line {
	seq++
	return catalog.Line{N: int64(seq), Kind: catalog.KindBase, Name: setName(catalog.KindBase, end, seq), Timeline: tl,
		StartLSN: start, EndLSN: endLSN, StartTime: end.Add(-10 * time.Second).Format(catalog.TimeLayout), EndTime: end.Format(catalog.TimeLayout),
		Time: end.Format(catalog.TimeLayout)}
}

func walAt(t time.Time, tl int, seg uint32) catalog.Line {
	seq++
	return catalog.Line{N: int64(seq), Kind: catalog.KindWAL, Timeline: tl, Name: fmt.Sprintf("%08X0000000000%06X.zst.age", tl, seg), Time: t.Format(catalog.TimeLayout)}
}

func histAt(t time.Time, tl int) catalog.Line {
	seq++
	return catalog.Line{N: int64(seq), Kind: catalog.KindWAL, Timeline: tl, Name: fmt.Sprintf("%08X.history.zst.age", tl), Time: t.Format(catalog.TimeLayout)}
}

func setAt(kind catalog.Kind, t time.Time) catalog.Line {
	seq++
	return catalog.Line{N: int64(seq), Kind: kind, Name: setName(kind, t, seq), Time: t.Format(catalog.TimeLayout)}
}

func deleted(r Retained) string {
	var s []string
	for _, l := range r.Delete {
		s = append(s, l.Name)
	}
	sort.Strings(s)
	return strings.Join(s, " ")
}

// A Friday of Tehran, at noon, at least min days before now.
func fridayAgo(min int) time.Time {
	tehran, _ := time.LoadLocation("Asia/Tehran")
	t := planNow.In(tehran).AddDate(0, 0, -min)
	for t.Weekday() != time.Friday {
		t = t.AddDate(0, 0, -1)
	}
	return time.Date(t.Year(), t.Month(), t.Day(), 12, 0, 0, 0, tehran).UTC()
}

// 9.5: bases and WAL for 14 days with the base before the window; Friday bases for 5 weeks with the WAL of their own backup.
func TestRetentionPlanPostgres(t *testing.T) {
	fri := fridayAgo(20)
	friOld := fridayAgo(40)
	b1 := baseAt(ago(day(1)), 1, "0/9000028", "0/9000100")
	b3 := baseAt(ago(day(3)), 1, "0/8000028", "0/8000100")
	anchor := baseAt(ago(day(15)), 1, "0/5000028", "0/5000100") // the newest base before the 14-day window
	older := baseAt(ago(day(16)), 1, "0/4000028", "0/4000100")  // not a Friday... may be; fixed below
	friB := baseAt(fri, 1, "0/2000028", "0/2000100")
	friOldB := baseAt(friOld, 1, "0/1000028", "0/1000100")
	// The days 15 and 16 may fall on a Friday of Tehran: move them off it so the test judges the 14-day rule alone.
	tehran, _ := time.LoadLocation("Asia/Tehran")
	for _, b := range []*catalog.Line{&anchor, &older} {
		for endOf(*b).In(tehran).Weekday() == time.Friday {
			e := endOf(*b).Add(-24 * time.Hour)
			*b = baseAt(e, 1, b.StartLSN, b.EndLSN)
		}
	}
	walOld := walAt(ago(day(30)), 1, 0x01)         // before every kept base's range: goes
	walFri := walAt(fri.Add(time.Minute), 1, 0x02) // inside the Friday base's range 02..02: stays
	walFriOut := walAt(fri.Add(time.Hour), 1, 0x03)
	walGap := walAt(ago(day(25)), 1, 0x04) // not in any range, older than the anchor's start
	walAnchor := walAt(anchor.At().Add(time.Minute), 1, 0x05)
	walNew := walAt(ago(time.Hour), 1, 0x09)
	// In the order of a chain, by time: the line written last is the one with the latest date while the clock only moves forward.
	lines := []catalog.Line{friOldB, walOld, walGap, friB, walFri, walFriOut, older, anchor, walAnchor, b3, b1, walNew}
	sort.SliceStable(lines, func(i, j int) bool { return lines[i].At().Before(lines[j].At()) })
	got := deleted(Plan(lines, planNow, nil))
	for _, gone := range []catalog.Line{walOld, friOldB, walFriOut, walGap, older} {
		if !strings.Contains(got, gone.Name) {
			t.Errorf("%s is kept", gone.Name)
		}
	}
	for _, kept := range []catalog.Line{friB, walFri, anchor, walAnchor, b3, b1, walNew} {
		if strings.Contains(got, kept.Name) {
			t.Errorf("%s is deleted", kept.Name)
		}
	}
}

// The only base is old: it stays, because a window needs one, and the WAL after it stays too.
func TestRetentionNeverDeletesTheOnlyBase(t *testing.T) {
	b := baseAt(ago(day(20)), 1, "0/2000028", "0/2000100")
	w := walAt(ago(day(19)), 1, 0x03)
	if got := deleted(Plan([]catalog.Line{b, w}, planNow, nil)); got != "" {
		t.Fatalf("deleted: %s", got)
	}
	if got := deleted(Plan(nil, planNow, nil)); got != "" {
		t.Fatalf("an empty catalog deleted %s", got)
	}
}

func TestRetentionClickHouseSecretsAndHistory(t *testing.T) {
	var lines []catalog.Line
	var chNames, secNames []string
	for i := 0; i < 9; i++ {
		l := setAt(catalog.KindClickHouse, ago(day(i)+time.Hour))
		lines = append(lines, l)
		chNames = append(chNames, l.Name)
	}
	for _, d := range []int{1, 5, 10, 20, 30, 36, 90} {
		l := setAt(catalog.KindSecrets, ago(day(d)))
		lines = append(lines, l)
		secNames = append(secNames, l.Name)
	}
	got := deleted(Plan(lines, planNow, nil))
	// The newest 7 ClickHouse objects stay; the two oldest go.
	for i, n := range chNames {
		if (i >= 7) != strings.Contains(got, n) {
			t.Errorf("clickhouse %d: deleted=%v", i, strings.Contains(got, n))
		}
	}
	// Secrets: within 35 days; with no base that needs them the 36 and 90 day ones go.
	for i, n := range secNames {
		if (i >= 5) != strings.Contains(got, n) {
			t.Errorf("secrets %d: deleted=%v", i, strings.Contains(got, n))
		}
	}
	// A secrets set that is the only one stays whatever its age.
	only := setAt(catalog.KindSecrets, ago(day(200)))
	if got := deleted(Plan([]catalog.Line{only}, planNow, nil)); got != "" {
		t.Fatalf("the only secrets object: %s", got)
	}
	// History files stay while a base or segment of their timeline or a later one stays.
	base2 := baseAt(ago(day(1)), 2, "0/9000028", "0/9000100")
	h1, h2, h3 := histAt(ago(day(40)), 1), histAt(ago(day(40)), 2), histAt(ago(day(40)), 3)
	got = deleted(Plan([]catalog.Line{h1, h2, h3, base2}, planNow, nil))
	if strings.Contains(got, h1.Name) || strings.Contains(got, h2.Name) || !strings.Contains(got, h3.Name) {
		t.Fatalf("history files: deleted %q", got)
	}
}

// Retention deletes under the lock, and an old catalog file goes only when none of its objects is left.
// A rotation of every key domain writes about fifteen sets in an hour, and a restore to a time before it needs the set of before it: that is where the
// key lines are that the rows of the older base name (9.6 step 8).
func TestRetentionKeepsTheSecretsAKeptBaseNeeds(t *testing.T) {
	base := baseAt(ago(day(10)), 1, "0/5000028", "0/5000100")
	fresh := baseAt(ago(time.Hour), 1, "0/9000028", "0/9000100")
	stale := setAt(catalog.KindSecrets, ago(day(60))) // an older set than the one the base was made under
	old := setAt(catalog.KindSecrets, ago(day(50)))   // the set in force when the base was made: no key changed until the rotation
	lines := []catalog.Line{base, fresh, stale, old}
	var rotation []catalog.Line
	for i := range 15 {
		l := setAt(catalog.KindSecrets, ago(day(2)+time.Duration(i)*4*time.Minute))
		rotation = append(rotation, l)
	}
	got := deleted(Plan(append(lines, rotation...), planNow, nil))
	if strings.Contains(got, old.Name) {
		t.Error("the set from before the rotation is deleted while a base from before it is kept")
	}
	for i, l := range rotation {
		if strings.Contains(got, l.Name) {
			t.Errorf("set %d of the rotation is deleted", i)
		}
	}
	if !strings.Contains(got, stale.Name) {
		t.Error("a set that no kept base needs is kept after 35 days")
	}
	// With the only base older than 35 days, a set written after it stays as well: a restore may ask for any time since.
	lone := baseAt(ago(day(45)), 1, "0/2000028", "0/2000100")
	since := setAt(catalog.KindSecrets, ago(day(40)))
	got = deleted(Plan([]catalog.Line{lone, stale, old, since, rotation[0]}, planNow, nil))
	if strings.Contains(got, since.Name) || strings.Contains(got, old.Name) || !strings.Contains(got, stale.Name) {
		t.Errorf("with one old base: %s", got)
	}
}

func TestRetentionRemovesObjectsAndOldCatalogFiles(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.now = time.Date(2026, 9, 1, 10, 0, 0, 0, time.UTC)
	r.queue(seg3, "old segment")
	if _, err := r.env.BaseRun(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := r.env.WALRun(ctx); err != nil {
		t.Fatal(err)
	}
	r.now = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if _, err := r.env.BaseRun(ctx); err != nil {
		t.Fatal(err)
	}
	r.queue(seg4, "new segment")
	if _, err := r.env.WALRun(ctx); err != nil {
		t.Fatal(err)
	}
	files, _ := catalog.ListFiles(r.env.Paths.Repo)
	if len(files) != 2 {
		t.Fatalf("catalog files: %v", files)
	}
	rep, err := r.env.Retention(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The September base is the anchor of the window (no base is older than the 14 days but it), so it stays with the WAL after it;
	// nothing is deleted, and with it the September file stays.
	if rep.Objects != 0 || rep.Files != 0 {
		t.Fatalf("report: %+v", rep)
	}
	// A second base inside the window makes the September base unneeded.
	r.now = time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	if _, err := r.env.BaseRun(ctx); err != nil {
		t.Fatal(err)
	}
	r.now = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	if _, err := r.env.BaseRun(ctx); err != nil {
		t.Fatal(err)
	}
	rep, err = r.env.Retention(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Objects == 0 {
		t.Fatalf("nothing was deleted: %+v", rep)
	}
	if _, err := os.Stat(filepath.Join(r.env.Paths.Repo, "wal", "00000001", seg3+".zst.age")); !os.IsNotExist(err) {
		t.Fatal("the old segment stayed")
	}
	if v := r.verify(); !v.OK() {
		t.Fatalf("verify after retention: %+v", v)
	}
}

// A span ends at a gap line and a base after it opens the next; the newest window is the one that ends last. Mutation: the segments after
// a gap line extending the span of a base from before it.
func TestWindows(t *testing.T) {
	at := func(h, m int) time.Time { return time.Date(2026, 12, 1, h, m, 0, 0, time.UTC) }
	b1 := baseAt(at(1, 0), 1, "0/3000028", "0/3000100")
	w3, w4 := walAt(at(1, 1), 1, 3), walAt(at(2, 0), 1, 4)
	g := catalog.Line{Kind: catalog.KindGap, Reason: "queue", Time: at(3, 0).Format(catalog.TimeLayout)}
	w5 := walAt(at(4, 0), 1, 5)
	b2 := baseAt(at(5, 0), 1, "0/6000028", "0/6000100")
	w6, w7 := walAt(at(5, 1), 1, 6), walAt(at(6, 0), 1, 7)
	number := func(lines ...catalog.Line) []catalog.Line {
		for i := range lines {
			lines[i].N = int64(i + 1)
		}
		return lines
	}
	all := func(catalog.Line) bool { return true }
	ws := Windows(number(b1, w3, w4, g, w5, b2, w6, w7), all)
	if len(ws) != 2 || !ws[0].From.Equal(at(1, 0)) || !ws[0].To.Equal(at(2, 0)) || !ws[1].From.Equal(at(5, 0)) || !ws[1].To.Equal(at(6, 0)) {
		t.Fatalf("a gap closes the window and a base opens the next: %+v", ws)
	}
	if best, ok := NewestWindow(ws, at(7, 0)); !ok || !best.From.Equal(at(5, 0)) {
		t.Fatalf("the newest window: %+v", best)
	}
	// A window that starts after now, which a clock running ahead dated, is not the newest one unless there is no other. Mutation: the
	// window that ends last, whatever it starts.
	dated := []Window{ws[0], ws[1], {Timeline: 1, From: at(9, 0), To: at(9, 0), Point: true}}
	if best, ok := NewestWindow(dated, at(7, 0)); !ok || !best.From.Equal(at(5, 0)) {
		t.Fatalf("with a point dated ahead: %+v", best)
	}
	if best, ok := NewestWindow(dated[2:], at(7, 0)); !ok || !best.Point {
		t.Fatalf("with that point alone: %+v", best)
	}
	// With the later base gone, the window is the earlier span, closed at the gap.
	ws = Windows(number(b1, w3, w4, g, w5), all)
	if len(ws) != 1 || !ws[0].To.Equal(at(2, 0)) {
		t.Fatalf("the span before a gap: %+v", ws)
	}
	if _, ok := NewestWindow(nil, at(7, 0)); ok {
		t.Fatal("a window of nothing")
	}
	if _, open := LastGapWithoutBase([]catalog.Line{b1, g, w5}); !open {
		t.Fatal("a gap with no base after it is open")
	}
	if _, open := LastGapWithoutBase([]catalog.Line{g, b2}); open {
		t.Fatal("a gap with a later base is closed")
	}
}

// The catalog files that go are a leading run (9.4): a month in the middle whose objects have all aged out stays while an older month
// still holds a kept object, because the line numbers must not jump (P7A5-r1-4).
func TestRetentionRemovesOnlyALeadingRunOfCatalogFiles(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	w, err := r.env.writer()
	if err != nil {
		t.Fatal(err)
	}
	h := strings.Repeat("a", 64)
	// October: a ClickHouse object that the "newest seven" keeps, whatever its age.
	ch := setName(catalog.KindClickHouse, time.Date(2026, 10, 5, 3, 0, 0, 0, time.UTC), 1)
	if err := os.MkdirAll(filepath.Join(r.env.Paths.Repo, "clickhouse"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.env.Paths.Repo, "clickhouse", ch), []byte("x"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(ctx, catalog.Line{Kind: catalog.KindClickHouse, Name: ch, Size: 1, SHA256: h, SysID: testSys, Rcpt: h, Time: "2026-10-05T03:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	// November: a WAL line whose object has aged away already.
	if _, err := w.Append(ctx, catalog.Line{Kind: catalog.KindWAL, Name: seg3 + ".zst.age", Size: 1, SHA256: h, SysID: testSys, Rcpt: h, Timeline: 1, Plain: h, Time: "2026-11-05T03:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	r.now = time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	if _, err := r.env.BaseRun(ctx); err != nil {
		t.Fatal(err)
	}
	rep, err := r.env.Retention(ctx)
	if err != nil {
		t.Fatal(err)
	}
	names, _ := catalog.ListFiles(r.env.Paths.Repo)
	if rep.Files != 0 || len(names) != 3 {
		t.Fatalf("a middle file went: %+v %v", rep, names)
	}
	files, err := catalog.ReadFiles(r.env.Paths.Repo)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := catalog.Verify(files, r.keys, nil); err != nil {
		t.Fatalf("the chain after retention: %v", err)
	}
}
