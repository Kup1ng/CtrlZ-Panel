//go:build linux

package hubingest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// A full disk under the hub's write-ahead logs, on a real filesystem (p5-analytics 11.6). The other disk tests pin what statfs says;
// here the disk is a tmpfs of its own, so the free space, the write that fails and the space that comes back are the kernel's. Mounting
// it needs root, so it runs where CTRLZ_CI=1, on a throwaway machine with a sudo that asks nothing.

// mountTmpfs mounts a filesystem of size for this test, owned by the test's user.
func mountTmpfs(t *testing.T, size string) string {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	mount := exec.Command(sh, "-c", `exec sudo -n mount -t tmpfs -o "size=$1,uid=$2,gid=$3,mode=0700" ctrlz-chfault "$0"`,
		dir, size, strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid()))
	if out, err := mount.CombinedOutput(); err != nil {
		t.Fatalf("the tmpfs did not mount: %v: %s", err, out)
	}
	t.Cleanup(func() {
		if out, err := exec.Command(sh, "-c", `exec sudo -n umount "$0"`, dir).CombinedOutput(); err != nil {
			t.Errorf("the tmpfs did not unmount: %v: %s", err, out)
		}
	})
	return dir
}

// fill writes a file of its own under dir until no more than keep of the filesystem is free (0: until no write fits), and returns what
// takes it away again.
func fill(t *testing.T, dir string, keep float64) (free func()) {
	t.Helper()
	path := filepath.Join(dir, "ballast")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	chunk := make([]byte, 64<<10)
	for freeFraction(dir) > keep {
		if _, err := f.Write(chunk); err != nil {
			break
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if got := freeFraction(dir); got > keep {
		t.Fatalf("the disk was not filled: %.3f is free, %.3f was wanted", got, keep)
	}
	return func() {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}

// namedBatch is a log batch whose rows have names no other row has, with enough chance in them that they stay large when sealed.
func namedBatch(w *world, id uint64) (*telemetryv1.LogBatch, []string) {
	w.t.Helper()
	rows := make([]*telemetryv1.LogRow, 1000)
	names := make([]string, len(rows))
	for i := range rows {
		var noise [16]byte
		if _, err := rand.Read(noise[:]); err != nil {
			w.t.Fatal(err)
		}
		label := fmt.Sprintf("b%dr%d-%s", id, i, hex.EncodeToString(noise[:]))
		names[i] = label + ".example"
		rows[i] = w.row(epA, ago(w, time.Minute), func(r *telemetryv1.LogRow) { r.QnameWire = wireName(label, "example") })
	}
	return w.logBatch(id, rows...), names
}

// wantOnce requires the stored rows to be exactly the rows of names, each once.
func wantOnce(t *testing.T, w *world, when string, names []string) {
	t.Helper()
	got := map[string]int{}
	for _, r := range w.sink.raws() {
		got[r.qname]++
	}
	wrong := 0
	for _, n := range names {
		if got[n] != 1 {
			wrong++
		}
		delete(got, n)
	}
	if wrong != 0 || len(got) != 0 {
		t.Fatalf("%s: %d of %d acknowledged rows are not stored exactly once, and %d rows are stored that were not acknowledged", when, wrong, len(names), len(got))
	}
}

// The mutations this catches: the free reserve removed from the intake (the disk then runs to its end); a failed append acknowledged,
// or remembered in the dedupe ring so that the resend is answered without being stored; half a record left in the log; a writer that
// moves its positions when the piece file could not be written; a hub that does not start on a full disk.
func TestAFullHubDiskRefusesBatchesAndStoresEachOnceAfterwards(t *testing.T) {
	if os.Getenv("CTRLZ_CI") != "1" {
		t.Skip("mounts a tmpfs with sudo: runs where CTRLZ_CI=1, on a throwaway machine")
	}
	disk := mountTmpfs(t, "32m")
	// blind stands for what takes the disk between the check of the free space and the write: statfs still sees room.
	var blind atomic.Bool
	tune := func(c *Config) {
		c.Dir, c.SegmentBytes = disk, 256<<10
		c.DiskFree = func(p string) float64 {
			if blind.Load() {
				return 1
			}
			return freeFraction(p)
		}
	}
	w := newWorld(t, tune)
	full := telemetryv1.AckRefusal_ACK_REFUSAL_FULL
	var stored []string // the names of every row the node was told is durable
	id := uint64(0)
	next := func() (*telemetryv1.LogBatch, []string) { id++; return namedBatch(w, id) }
	take := func(b *telemetryv1.LogBatch, names []string, when string) {
		t.Helper()
		if a := w.sendLogs(node1, b); !a.Durable {
			t.Fatalf("%s: batch %d: %+v", when, b.BatchId, a)
		}
		stored = append(stored, names...)
	}
	writer := func() *streamWriter {
		wr := &streamWriter{in: w.in, s: streamLogs}
		w.in.cp.read(func(d *cpFile) { wr.seq = d.stream(streamLogs.name()).LastSeq })
		return wr
	}

	// The reserve. The disk is filled to a little over the floor, and batches arrive until one is refused.
	free := fill(t, disk, 0.11)
	var refused *telemetryv1.LogBatch
	var refusedNames []string
	for i := 0; i < 50 && refused == nil; i++ {
		b, names := next()
		switch a := w.sendLogs(node1, b); {
		case a.Durable:
			stored = append(stored, names...)
		case a.Refused == full:
			refused, refusedNames = b, names
		default:
			t.Fatalf("batch %d: %+v", b.BatchId, a)
		}
	}
	if refused == nil || len(stored) == 0 {
		t.Fatalf("batches were not taken and then refused: %d rows taken, refused %v", len(stored), refused != nil)
	}
	if left := freeFraction(disk); left < 0.08 {
		t.Errorf("the intake went on until %.3f of the disk was free: the reserve is 0.10", left)
	}
	if st := w.in.Stats(); st["wal_full"] != 1 || st["wal_append_failed"] != 0 {
		t.Errorf("the batch was to be refused by the reserve, before a write: %v", st)
	}
	if n := w.raised(store.HubAlertWALFull); n != 1 {
		t.Errorf("%d hub_wal_full alerts were raised for the reserve", n)
	}
	// What was acknowledged is stored while the disk is at its floor.
	w.step(streamLogs)
	wantOnce(t, w, "at the reserve", stored)

	ended := w.resolved(store.HubAlertWALFull, node1.String())
	free()
	take(refused, refusedNames, "the resend once there is room")
	if got := w.resolved(store.HubAlertWALFull, node1.String()); got != ended+1 {
		t.Errorf("the alert was not ended when the disk had room again: %d resolutions, %d before", got, ended)
	}
	w.step(streamLogs)
	wantOnce(t, w, "after the reserve", stored)

	// The disk at its end. Two batches are taken and not yet read, then nothing is free.
	blind.Store(true)
	for range 2 {
		b, names := next()
		take(b, names, "before the disk is full")
	}
	free = fill(t, disk, 0)
	lost, lostNames := next()
	if a := w.sendLogs(node1, lost); a.Durable || a.Refused != full {
		t.Fatalf("a batch that could not be written was answered %+v", a)
	}
	start := (w.clk.now().Unix() - 900) / 300 * 300
	counters := w.counterBatch(1, start, 300, counterRows(epA))
	if a := w.sendCounters(node1, counters); a.Durable || a.Refused != full {
		t.Fatalf("counters that could not be written were answered %+v", a)
	}
	if st := w.in.Stats(); st["wal_append_failed"] != 2 {
		t.Errorf("the two writes did not fail on the full disk: %v", st)
	}
	if n := w.raised(store.HubAlertWALFull); n != 2 {
		t.Errorf("%d hub_wal_full alerts: a disk that fills again is a new one at once", n)
	}
	before := len(w.sink.raws())
	wr := writer()
	if _, err := wr.step(context.Background()); err == nil {
		t.Fatal("the writer made a piece with no room for its file")
	}
	wr.afterFailure() // as its loop does
	if n := len(w.sink.raws()); n != before {
		t.Fatalf("%d rows were inserted under a piece that could not be written", n-before)
	}

	// A restart while the disk is still full: the hub comes up on what it has.
	w.in.Close()
	w.start(tune)
	if st := w.in.Stats(); st["wal_damaged_bytes"] != 0 || w.alerted(store.HubAlertIngestWALDropped) {
		t.Errorf("a failed write left damage in the log: %v", st)
	}

	free()
	blind.Store(false)
	w.step(streamLogs)
	wantOnce(t, w, "after the disk was full", stored)
	take(lost, lostNames, "the resend once there is room")
	w.step(streamLogs)
	wantOnce(t, w, "after the resend", stored)
	if a := w.sendCounters(node1, counters); !a.Durable {
		t.Fatalf("counters resent: %+v", a)
	}
	w.step(streamCounters)
	if c, k := len(w.sink.counts()), len(w.sink.cats()); c != 2 || k != 1 {
		t.Errorf("one counter batch is stored as %d counts and %d categories", c, k)
	}
}
