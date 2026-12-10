package hubingest

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
)

// TestAFullSpeedDrainAtTheNodesPaceMeetsNoRateAndEveryBatchIsStoredOnce is the hub's half of P5 11.5 item 1, the return after an outage:
// a node that sends its kept files at the pace it is held to (4.5), once as files of 10,000 rows at the row limit and once as files of
// a few rows at the batch limit, is answered durable every time, and what it sent is stored once. The pace is the limiters' own numbers
// with the clock moved by exactly one interval between sends, so a limiter that is stricter than the node's pace shows as a RATE here and
// not as a node that never finishes its drain after three days. The node's pace and its 3 days of spool are the Node repository's tests and
// the server run.
func TestAFullSpeedDrainAtTheNodesPaceMeetsNoRateAndEveryBatchIsStoredOnce(t *testing.T) {
	w := newWorld(t, nil)
	var sent uint64
	drain := func(name string, batches, rows int, every time.Duration, first uint64) {
		t.Helper()
		for i := 0; i < batches; i++ {
			w.clk.add(every)
			rs := make([]*telemetryv1.LogRow, rows)
			for j := range rs {
				rs[j] = w.row(epA, ago(w, time.Minute), nil)
			}
			if a := w.sendLogs(node1, w.logBatch(first+uint64(i), rs...)); !a.Durable {
				t.Fatalf("%s: batch %d of %d was answered %+v at the node's own pace", name, i+1, batches, a)
			}
			sent += uint64(rows)
		}
	}
	// The row limiter starts with a burst of 4 s, 200,000 rows, which 12 files of 10,000 would never leave: a limiter at a fifth of the
	// node's pace would pass. So the burst is spent first, 20 files at one instant (all inside the burst, so all durable), and the files
	// that follow are paid for by the refill alone: 5 files a second of 10,000 rows is 50,000 rows a second, the row limit, and the
	// bytes of such files are under the byte limit. A limiter that refills slower than the node sends answers RATE at the first of them.
	drain("the burst of full files", 20, 10_000, 0, 1)
	drain("full files at the row limit", 12, 10_000, time.Second/(LogRowsPerSec/10_000), 100)
	// 20 files a second of 3 rows, the batch limit.
	drain("files of a few rows", 300, 3, time.Second/LogBatchesPerSec, 1000)
	w.step(streamLogs)
	if got := uint64(len(w.sink.raws())); got != sent {
		t.Fatalf("%d rows stored of %d sent: a drain at the node's pace loses or repeats rows", got, sent)
	}
	if w.in.Stats()["log_batch_rate"] != 0 {
		t.Fatalf("the drain was refused with RATE %d times", w.in.Stats()["log_batch_rate"])
	}
}

// copyTree copies a directory tree, for the test that puts the hub_spool volume back to an earlier state.
func copyTree(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		dst := filepath.Join(to, rel)
		if d.IsDir() {
			return os.MkdirAll(dst, 0o700)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, b, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestAHubSpoolPutBackToAnEarlierCopyStoresEveryLaterBatchAndTakesNoneForADuplicate (11.5 item 2, last sentence): the volume is restored
// from a copy an hour old. The batches the node sent after the copy were acknowledged and are gone from the node, so they are what the
// restore loses (and what the ClickHouse rows already hold); the batches it sends after the restore are new, and none of them may be
// answered as a resend of an id the restored ring remembers from before, or be dropped by the token of a block of the lost stretch.
// The checkpoint is deleted on top of that, which a restore from a file copy that missed it also does.
func TestAHubSpoolPutBackToAnEarlierCopyStoresEveryLaterBatchAndTakesNoneForADuplicate(t *testing.T) {
	for _, deleteCheckpoint := range []bool{false, true} {
		name := "with the checkpoint of the copy"
		if deleteCheckpoint {
			name = "with the checkpoint deleted"
		}
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, nil)
			send := func(first, last uint64) {
				for i := first; i <= last; i++ {
					w.clk.add(time.Second)
					if a := w.sendLogs(node1, w.logBatch(i, w.row(epA, ago(w, time.Minute), func(r *telemetryv1.LogRow) { r.Qtype = uint32(i) }))); !a.Durable {
						t.Fatalf("batch %d: %+v", i, a)
					}
				}
				w.step(streamLogs)
			}
			send(1, 5)
			w.in.Close()
			copyDir := t.TempDir()
			copyTree(t, w.dir, copyDir)
			w.start(nil)
			send(6, 10)
			w.in.Close()
			if err := os.RemoveAll(w.dir); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(w.dir, 0o700); err != nil {
				t.Fatal(err)
			}
			copyTree(t, copyDir, w.dir)
			if deleteCheckpoint {
				if err := os.Remove(filepath.Join(w.dir, "checkpoint.json")); err != nil {
					t.Fatal(err)
				}
			}
			w.start(nil)
			send(11, 15)
			stored := map[uint32]int{}
			for _, r := range w.sink.raws() {
				stored[uint32(r.qtype)]++
			}
			for i := uint32(11); i <= 15; i++ {
				if stored[i] != 1 {
					t.Errorf("batch %d is stored %d times after the restore, want 1 (stored: %v)", i, stored[i], stored)
				}
			}
			for i := uint32(1); i <= 10; i++ {
				if stored[i] != 1 && !(deleteCheckpoint && i <= 5 && stored[i] == 2) {
					t.Errorf("batch %d is stored %d times, want 1 (a deleted checkpoint reads the WAL again from its oldest segment, which may store at most one segment and one piece twice)", i, stored[i])
				}
			}
		})
	}
}
