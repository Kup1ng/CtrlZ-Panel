package backup

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// disks gives each path of the rig its own free and total bytes (the longest matching prefix wins).
type disks map[string][2]uint64

func (d disks) read(path string) (uint64, uint64, error) {
	best := ""
	for p := range d {
		if strings.HasPrefix(path, p) && len(p) > len(best) {
			best = p
		}
	}
	v := d[best]
	return v[0], v[1], nil
}

func TestBaseRefusedWithoutRoomBeforePgBasebackup(t *testing.T) {
	r := newRig(t)
	r.pg.size = "2000000000" // 2 GB of data
	d := disks{r.env.Paths.Staging: {1 << 30, 100 << 30}, r.env.Paths.Repo: {50 << 30, 100 << 30}}
	r.env.Disk = d.read
	_, err := r.env.BaseRun(testCtx())
	if !errors.Is(err, ErrNoSpace) {
		t.Fatalf("err %v", err)
	}
	if strings.Contains(err.Error(), "/") && strings.Contains(err.Error(), r.env.Paths.Staging) {
		t.Fatalf("the error names a path: %v", err)
	}
	if ents, _ := os.ReadDir(r.env.Paths.Staging); len(ents) != 0 {
		t.Fatalf("pg_basebackup ran: %v", ents)
	}
	if n := len(r.lineKinds(catalog.KindBase)); n != 0 {
		t.Fatalf("%d base lines", n)
	}
	// Room in the staging volume but not in the repository: refused too, once a first object tells how big the next is.
	d[r.env.Paths.Staging] = [2]uint64{50 << 30, 100 << 30}
	if _, err := r.env.BaseRun(testCtx()); err != nil {
		t.Fatalf("with room: %v", err)
	}
	d[r.env.Paths.Repo] = [2]uint64{MinFreeBytes + 1, 100 << 30}
	r.now = r.now.Add(1e9 * 3600)
	if _, err := r.env.BaseRun(testCtx()); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("a full repository: %v", err)
	}
	if n := len(r.lineKinds(catalog.KindBase)); n != 1 {
		t.Fatalf("%d base lines", n)
	}
}

func TestCHRunRefusedWithoutRoomInTheRepository(t *testing.T) {
	r, f := chRig(t)
	r.env.Disk = disks{r.env.Paths.Repo: {MinFreeBytes - 1, 100 << 30}}.read
	if _, err := r.env.CHRun(testCtx()); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("err %v", err)
	}
	if len(f.names) != 0 {
		t.Fatal("BACKUP ran with no room for its copy")
	}
}

func TestQueueGuardStopsKeepingSegmentsBeforeTheDiskFills(t *testing.T) {
	r := newRig(t)
	ctx := testCtx()
	// First run makes `.on`, a gap line and asks for a base; do that and a base so the window is open.
	if _, err := r.env.WALRun(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := r.env.BaseRun(ctx); err != nil {
		t.Fatal(err)
	}
	gap := filepath.Join(r.env.Paths.WALArchive, ".gap")
	r.env.Disk = disks{r.env.Paths.WALArchive: {10 << 30, 100 << 30}}.read
	rep, err := r.env.WALRun(ctx)
	if err != nil || rep.QueueGuard {
		t.Fatalf("a disk with room tripped the guard: %+v %v", rep, err)
	}
	if _, err := os.Stat(gap); err == nil {
		t.Fatal("`.gap` made on a disk with room")
	}
	// A disk under the floor with nothing waiting is not the queue's doing: dropping segments would only cost recovery window, and the
	// next run would ask for a base again every other minute (P7B6-r1-2).
	r.env.Disk = disks{r.env.Paths.WALArchive: {4 << 30, 100 << 30}}.read
	for i := 0; i < 3; i++ {
		rep, err = r.env.WALRun(ctx)
		if err != nil || rep.QueueGuard || rep.NeedBase {
			t.Fatalf("an empty queue tripped the guard on run %d: %+v %v", i, rep, err)
		}
		if _, err := os.Stat(gap); err == nil {
			t.Fatal("`.gap` made with nothing in the queue")
		}
	}
	// A segment that cannot be archived stays queued (here the same name with other content): that queue is the one that may fill the disk.
	r.queue(seg3, "first")
	if _, err := r.env.WALRun(ctx); err != nil {
		t.Fatal(err)
	}
	r.queue(seg3, "other")
	// 4 percent free: under the floor.
	rep, err = r.env.WALRun(ctx)
	// No base from this run: one taken before the gap line of the next run would not open the window again.
	if err != nil || !rep.QueueGuard || rep.NeedBase {
		t.Fatalf("the guard did not trip: %+v %v", rep, err)
	}
	if _, err := os.Stat(gap); err != nil {
		t.Fatal("`.gap` was not made")
	}
	os.Remove(filepath.Join(r.env.Paths.WALArchive, seg3))
	// The next run closes the window with a gap line, once.
	before := len(r.lineKinds(catalog.KindGap))
	r.env.Disk = disks{r.env.Paths.WALArchive: {40 << 30, 100 << 30}}.read
	r.now = r.now.Add(baseSpacing) // the base above was a moment ago
	if rep, err := r.env.WALRun(ctx); err != nil || !rep.NeedBase {
		t.Fatalf("the run after the guard asks for no base: %+v %v", rep, err)
	}
	if got := len(r.lineKinds(catalog.KindGap)); got != before+1 {
		t.Fatalf("gap lines %d -> %d", before, got)
	}
	if _, err := os.Stat(gap); err == nil {
		t.Fatal("`.gap` stays after the queue is empty")
	}
}

func TestAnUnreadableDiskIsNotAFullDisk(t *testing.T) {
	r := newRig(t)
	r.env.Disk = func(string) (uint64, uint64, error) { return 0, 0, errors.New("no statfs") }
	if r.env.queueFull() {
		t.Fatal("the queue guard trips on a disk it cannot read")
	}
	// A base needs the answer, though: a run that cannot see its room does not go on.
	if _, err := r.env.BaseRun(testCtx()); err == nil {
		t.Fatal("a base ran with no way to read the free space")
	}
}
