package hubwal

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func mustAppend(t *testing.T, l *Log, k Kind, b []byte) {
	t.Helper()
	tk, err := l.Append(k, 7, b)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := tk.Wait(); err != nil {
		t.Fatal(err)
	}
}

func drain(t *testing.T, r *Reader) (out [][]byte, corrupt int) {
	t.Cleanup(r.Close)
	t.Helper()
	for {
		rec, err := r.Next()
		switch {
		case err == nil:
			out = append(out, rec.Batch)
		case errors.Is(err, ErrCorrupt):
			corrupt++
		case errors.Is(err, io.EOF):
			return out, corrupt
		default:
			t.Fatal(err)
		}
	}
}

func TestAppendReadAndReleaseAcrossSegments(t *testing.T) {
	dir := t.TempDir()
	l, err := openLog(t, dir, Options{SegmentBytes: 100})
	if err != nil {
		t.Fatal(err)
	}
	var want [][]byte
	for i := 0; i < 10; i++ {
		b := bytes.Repeat([]byte{byte('a' + i)}, 40)
		want = append(want, b)
		mustAppend(t, l, 1, b)
	}
	r := l.NewReader(Pos{})
	got, bad := drain(t, r)
	if bad != 0 || len(got) != 10 {
		t.Fatalf("read %d records, %d corrupt", len(got), bad)
	}
	for i := range want {
		if !bytes.Equal(got[i], want[i]) {
			t.Fatalf("record %d differs", i)
		}
	}
	nums, _, _ := segments(dir)
	if len(nums) < 5 {
		t.Fatalf("100-byte segments held 10 records in %d segments", len(nums))
	}
	// The record's own End is what a checkpoint stores; releasing at the reader's position drops every older segment.
	before := l.Size()
	freed, err := l.Release(r.Pos())
	if err != nil || freed == 0 || l.Size() != before-freed {
		t.Fatalf("release freed %d (%v), size %d of %d", freed, err, l.Size(), before)
	}
	nums, _, _ = segments(dir)
	if len(nums) != 1 {
		t.Fatalf("%d segments left after the reader passed them all", len(nums))
	}
	// A reader started from the saved position sees only what comes after.
	pos := r.Pos()
	mustAppend(t, l, 1, []byte("later"))
	got, _ = drain(t, l.NewReader(pos))
	if len(got) != 1 || string(got[0]) != "later" {
		t.Fatalf("resumed read: %q", got)
	}
}

func TestAReaderNeverPassesTheLastFsync(t *testing.T) {
	l, err := openLog(t, t.TempDir(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(1, 1, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if got, _ := drain(t, l.NewReader(Pos{})); len(got) != 0 {
		t.Fatal("a record no fsync has covered was readable")
	}
	if err := l.Sync(); err != nil {
		t.Fatal(err)
	}
	if got, _ := drain(t, l.NewReader(Pos{})); len(got) != 1 {
		t.Fatal("the record is not readable after its fsync")
	}
}

func TestATornTailIsCutAtOpenAndTheLogGoesOn(t *testing.T) {
	dir := t.TempDir()
	l, _ := openLog(t, dir, Options{})
	mustAppend(t, l, 1, []byte("first"))
	mustAppend(t, l, 1, []byte("second"))
	_ = l.Close()
	seg := filepath.Join(dir, segName(1))
	f, err := os.OpenFile(seg, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write([]byte{0, 0, 0, 40, 1, 2, 3}) // a header torn in two
	_ = f.Close()
	l, err = openLog(t, dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	mustAppend(t, l, 1, []byte("third"))
	got, bad := drain(t, l.NewReader(Pos{}))
	if bad != 0 || len(got) != 3 || string(got[2]) != "third" {
		t.Fatalf("after the cut: %q, %d corrupt", got, bad)
	}
}

func TestACorruptRecordEndsItsSegmentAndTheReaderGoesToTheNext(t *testing.T) {
	dir := t.TempDir()
	l, _ := openLog(t, dir, Options{SegmentBytes: 60})
	mustAppend(t, l, 1, bytes.Repeat([]byte("x"), 30))
	mustAppend(t, l, 1, bytes.Repeat([]byte("y"), 30)) // the second segment starts here
	mustAppend(t, l, 1, bytes.Repeat([]byte("z"), 30))
	// Flip one byte of the first record's batch.
	seg := filepath.Join(dir, segName(1))
	raw, _ := os.ReadFile(seg)
	raw[headerLen+3] ^= 0xff
	if err := os.WriteFile(seg, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	got, bad := drain(t, l.NewReader(Pos{}))
	if bad != 1 || len(got) != 2 || got[0][0] != 'y' || got[1][0] != 'z' {
		t.Fatalf("read %d records and %d corrupt: %q", len(got), bad, got)
	}
}

func TestACorruptRecordInTheActiveSegmentForcesANewSegment(t *testing.T) {
	dir := t.TempDir()
	l, _ := openLog(t, dir, Options{})
	mustAppend(t, l, 1, []byte("good"))
	mustAppend(t, l, 1, []byte("bad!"))
	seg := filepath.Join(dir, segName(1))
	raw, _ := os.ReadFile(seg)
	raw[len(raw)-1] ^= 0xff
	_ = os.WriteFile(seg, raw, 0o600)
	r := l.NewReader(Pos{})
	got, bad := drain(t, r)
	if bad != 1 || len(got) != 1 {
		t.Fatalf("read %d, %d corrupt", len(got), bad)
	}
	mustAppend(t, l, 1, []byte("after"))
	got, _ = drain(t, r)
	if len(got) != 1 || string(got[0]) != "after" {
		t.Fatalf("the reader did not go on to the new segment: %q", got)
	}
}

func TestAReaderStartedAtARemovedSegmentTakesTheNextOne(t *testing.T) {
	dir := t.TempDir()
	l, _ := openLog(t, dir, Options{SegmentBytes: 50})
	for i := 0; i < 4; i++ {
		mustAppend(t, l, 1, bytes.Repeat([]byte{byte('a' + i)}, 30))
	}
	if _, err := l.Release(Pos{Seg: 3}); err != nil {
		t.Fatal(err)
	}
	got, _ := drain(t, l.NewReader(Pos{Seg: 1}))
	if len(got) != 2 {
		t.Fatalf("%d records from the segments that are left", len(got))
	}
}

func TestOneFsyncReleasesEveryTicketAndCountFromSkipsBatches(t *testing.T) {
	l, _ := openLog(t, t.TempDir(), Options{})
	var tickets []Ticket
	for i := 0; i < 20; i++ {
		tk, err := l.Append(1, 1, []byte("batch"))
		if err != nil {
			t.Fatal(err)
		}
		tickets = append(tickets, tk)
	}
	if !l.Dirty() {
		t.Fatal("not dirty with 20 appends waiting")
	}
	var wg sync.WaitGroup
	for _, tk := range tickets {
		wg.Add(1)
		go func() { defer wg.Done(); _ = tk.Wait() }()
	}
	if err := l.Sync(); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if l.Dirty() || l.CountFrom(Pos{}) != 20 {
		t.Fatalf("dirty %v, count %d", l.Dirty(), l.CountFrom(Pos{}))
	}
}

func TestRemoveDeletesTheDirectoryAndAnswersWaiters(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "n")
	l, _ := openLog(t, dir, Options{})
	tk, _ := l.Append(1, 1, []byte("x"))
	if err := l.Remove(); err != nil {
		t.Fatal(err)
	}
	if err := tk.Wait(); !errors.Is(err, ErrClosed) {
		t.Fatalf("waiter: %v", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the directory is still there")
	}
	if _, err := l.Append(1, 1, nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("append after remove: %v", err)
	}
}

func TestABatchOverTheBoundIsRefused(t *testing.T) {
	l, _ := openLog(t, t.TempDir(), Options{})
	if _, err := l.Append(1, 1, make([]byte, MaxBatch+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("%v", err)
	}
}

// openLog opens a log and closes it with the test: an open handle keeps Windows from removing the temporary directory.
func openLog(t *testing.T, dir string, opt Options) (*Log, error) {
	t.Helper()
	l, err := Open(dir, opt)
	if err == nil {
		t.Cleanup(func() { _ = l.Close() })
	}
	return l, err
}

// A flipped bit inside the active segment, with whole records behind it, is not a torn tail: Open still cuts there (nothing after can be
// trusted) but says how much it cut, so the hub counts and alerts it (B2-r1-7).
func TestABadRecordInTheMiddleOfTheActiveSegmentIsReportedAndATornTailIsNot(t *testing.T) {
	dir := t.TempDir()
	l, _ := openLog(t, dir, Options{})
	mustAppend(t, l, 1, []byte("first-record"))
	mustAppend(t, l, 1, []byte("second-record"))
	mustAppend(t, l, 1, []byte("third-record"))
	_ = l.Close()
	seg := filepath.Join(dir, segName(1))
	raw, err := os.ReadFile(seg)
	if err != nil {
		t.Fatal(err)
	}
	// A torn tail first: half a record after the three good ones.
	if err := os.WriteFile(seg, append(append([]byte{}, raw...), 0, 0, 0, 40, 1, 2, 3), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err = openLog(t, dir, Options{})
	if err != nil || l.Damaged() != 0 {
		t.Fatalf("a torn tail is reported as damage: %v %d", err, l.Damaged())
	}
	_ = l.Close()
	// Now flip a byte in the body of the second record.
	flip := append([]byte{}, raw...)
	flip[headerLen+len("first-record")+headerLen+2] ^= 0xff
	if err := os.WriteFile(seg, flip, 0o600); err != nil {
		t.Fatal(err)
	}
	l, err = openLog(t, dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if l.Damaged() == 0 {
		t.Fatal("two acknowledged records went with a flipped bit and nobody was told")
	}
	got, _ := drain(t, l.NewReader(Pos{}))
	if len(got) != 1 || string(got[0]) != "first-record" {
		t.Fatalf("what is left: %q", got)
	}
}

// EachHead gives the start of every record from a position without reading the rest, and Unread counts what is not stored yet.
func TestEachHeadAndUnreadWalkTheRecordsFromAPosition(t *testing.T) {
	dir := t.TempDir()
	l, _ := openLog(t, dir, Options{SegmentBytes: 100})
	var want []string
	for i := 0; i < 8; i++ {
		b := bytes.Repeat([]byte{byte('a' + i)}, 40)
		want = append(want, string(b[:8]))
		mustAppend(t, l, 1, b)
	}
	var got []string
	l.EachHead(Pos{}, 8, func(h []byte) { got = append(got, string(h)) })
	if len(got) != 8 {
		t.Fatalf("%d heads", len(got))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("head %d is %q, want %q", i, got[i], want[i])
		}
	}
	r := l.NewReader(Pos{})
	t.Cleanup(r.Close)
	var end Pos
	for i := 0; i < 3; i++ {
		rec, err := r.Next()
		if err != nil {
			t.Fatal(err)
		}
		end = rec.End
	}
	got = nil
	l.EachHead(end, 8, func(h []byte) { got = append(got, string(h)) })
	if len(got) != 5 || got[0] != want[3] {
		t.Fatalf("from the third record on: %q", got)
	}
	if n, all := l.Unread(end), l.Unread(Pos{}); n <= 0 || n >= all || all != int64(8*(headerLen+40)) {
		t.Fatalf("unread %d of %d", n, all)
	}
	if l.Unread(l.End()) != 0 {
		t.Fatal("something unread after the end")
	}
}

// A segment that cannot be started (a full inode table, a read-only remount, a file that is already there) must not take the log down
// with it: the append is refused, the acknowledged records stay readable, and the next append after the cause is gone is accepted without
// a restart (P5 11.5 item 4). The rotation used to close the active segment before it had the next one, so one failed rotation left a
// closed file as the active segment and every later append failed for good. The blocker is a file of the next segment's own name,
// which fails O_EXCL on every system without needing a full disk.
func TestAFailedRotationRefusesTheAppendAndTheNextOneAfterTheCauseIsGoneIsAccepted(t *testing.T) {
	dir := t.TempDir()
	l, err := openLog(t, dir, Options{SegmentBytes: 100})
	if err != nil {
		t.Fatal(err)
	}
	first := bytes.Repeat([]byte{'a'}, 60)
	mustAppend(t, l, 1, first)
	blocker := filepath.Join(dir, segName(2))
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(1, 7, bytes.Repeat([]byte{'b'}, 60)); err == nil {
		t.Fatal("an append that needed a new segment succeeded with the segment's name taken")
	}
	// Nothing acknowledged is lost, and nothing half written is read.
	got, bad := drain(t, l.NewReader(Pos{}))
	if bad != 0 || len(got) != 1 || !bytes.Equal(got[0], first) {
		t.Fatalf("after the refusal the log reads %d records, %d corrupt", len(got), bad)
	}
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	second := bytes.Repeat([]byte{'c'}, 60)
	mustAppend(t, l, 1, second)
	got, bad = drain(t, l.NewReader(Pos{}))
	if bad != 0 || len(got) != 2 || !bytes.Equal(got[0], first) || !bytes.Equal(got[1], second) {
		t.Fatalf("after the cause is gone the log reads %d records, %d corrupt", len(got), bad)
	}
}
