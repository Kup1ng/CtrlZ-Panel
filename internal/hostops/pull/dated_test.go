package pull

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// A base made while the server's clock ran ahead is removed by the server once its recorded end has aged, and a pull must not then require
// it: a new off-site machine would fail on a missing object and acknowledge nothing. It also requires no older base in its place, which a
// server of an earlier release may have removed. Mutations: the anchor chosen with no look at the clock; an older base required instead.
func TestThePullRequiresNoBaseDatedAheadThatTheServerRemoved(t *testing.T) {
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	var lines []catalog.Line
	add := func(l catalog.Line) {
		l.N = int64(len(lines) + 1)
		lines = append(lines, l)
	}
	base := func(written, end time.Time, seg int) {
		add(catalog.Line{Kind: catalog.KindBase, Name: fmt.Sprintf("base-%d.zst.age", seg), Timeline: 1, StartLSN: fmt.Sprintf("0/%X000028", seg),
			EndLSN: fmt.Sprintf("0/%X000100", seg), StartTime: end.Add(-time.Minute).Format(catalog.TimeLayout),
			EndTime: end.Format(catalog.TimeLayout), Time: written.Format(catalog.TimeLayout)})
	}
	wal := func(at time.Time, seg int) {
		add(catalog.Line{Kind: catalog.KindWAL, Timeline: 1, Name: fmt.Sprintf("0000000100000000%08X.zst.age", seg), Time: at.Format(catalog.TimeLayout)})
	}
	old := now.Add(-33 * day) // not a Friday, which would be kept for five weeks
	base(old, old, 3)
	wal(old.Add(time.Minute), 3)
	// Made 25 days ago by a clock 10 days ahead; the next lines are dated by the right one again.
	ahead := now.Add(-15 * day)
	base(ahead, ahead, 4)
	wal(ahead.Add(time.Minute), 4)
	wal(now.Add(-24*day), 5)
	base(now.Add(-day), now.Add(-day), 6)
	wal(now.Add(-day+time.Minute), 6)

	kept := map[string]bool{}
	gone := map[string]bool{}
	for _, l := range backup.Plan(lines, now, func(catalog.Line) bool { return true }).Delete {
		gone[catalog.ObjectPath(l)] = true
	}
	for _, l := range lines {
		kept[catalog.ObjectPath(l)] = !gone[catalog.ObjectPath(l)]
	}
	if !gone[catalog.ObjectPath(lines[2])] {
		t.Fatal("the server keeps the base dated ahead; the case is not the one meant")
	}
	var required []string
	for _, l := range requiredObjects(lines, state{}, now) {
		required = append(required, l.Name)
		if !kept[catalog.ObjectPath(l)] {
			t.Errorf("the pull requires %s, which the server removed", l.Name)
		}
	}
	got := strings.Join(required, " ")
	if strings.Contains(got, "base-3.") || !strings.Contains(got, "base-6.") {
		t.Errorf("required: %s", got)
	}
}
