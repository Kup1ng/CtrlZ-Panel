// Package hubwal is the hub's write-ahead log of P5 5.3: one directory of segments for each node and stream, appended by the
// intake and read once, in order, by the writer.
//
// Why our own and not a library. The Go WAL libraries keep an index and compact; a read-once queue needs neither, and what it
// needs (a torn tail cut at start, a record that fails its CRC ending its segment, a group fsync that releases many appenders at
// once, a quota in bytes) is about 200 lines.
//
// A record is u32 length, u32 CRC-32C, u8 kind, i64 received, the batch. The length covers kind, received and the batch, and the
// CRC covers the same bytes, so a flipped length is caught by the CRC of whatever it then reads, or by the bound below.
//
// What a reader may see. A reader never reads past the last offset an fsync has covered, so a record the intake has written but
// not yet made durable (and so not yet acknowledged) is never stored: if the hub then dies, the node resends the batch and it is
// stored once, not twice.
package hubwal

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

const (
	// SegmentBytes is the size a segment is rotated at (5.3).
	SegmentBytes = 64 << 20
	// SyncBytes is the unsynced size that forces a sync at once, beside the 20 ms tick of the caller (5.2).
	SyncBytes = 4 << 20
	// MaxBatch bounds one record's batch. A log batch is at most 2 MiB sealed, so anything near this is a corrupt length and not data.
	MaxBatch = 4 << 20

	headerLen = 4 + 4 + 1 + 8
	segSuffix = ".seg"
)

var (
	// ErrCorrupt is returned by Reader.Next once for a segment whose record failed its CRC (or whose length is out of bound): the
	// reader has gone on to the next segment, and the caller counts and alerts.
	ErrCorrupt = errors.New("hubwal: a record failed its check; the rest of its segment is skipped")
	// ErrTooLarge is a batch over MaxBatch.
	ErrTooLarge = errors.New("hubwal: batch too large")
	// ErrClosed is an append to a log that was removed or closed.
	ErrClosed = errors.New("hubwal: log closed")
)

// crcTable is a function so the package holds no variable; MakeTable keeps its own once-built Castagnoli table, so a call costs a load.
func crcTable() *crc32.Table { return crc32.MakeTable(crc32.Castagnoli) }

// Kind says what a record holds. The writer reads it before it opens the batch.
type Kind byte

// Pos is a place in a log: a segment and the offset in it. The zero value is the beginning of the oldest segment.
type Pos struct {
	Seg uint64 `json:"seg"`
	Off int64  `json:"off"`
}

// Less orders positions.
func (p Pos) Less(o Pos) bool { return p.Seg < o.Seg || p.Seg == o.Seg && p.Off < o.Off }

// Record is one record read back. Batch is a fresh slice the caller may keep.
type Record struct {
	Kind     Kind
	Received int64
	Batch    []byte
	// End is the position after the record, which is what a checkpoint stores once the record has been stored.
	End Pos
}

// Options are the sizes; the zero value takes the numbers of 5.3 and 5.2.
type Options struct {
	SegmentBytes int64
	SyncBytes    int64
	// SyncFile replaces the fsync of the segment file; nil is File.Sync. It is a seam for the fault tests of the intake (a disk that takes
	// writes and fails every fsync cannot be made on a test machine otherwise); the hub never sets it.
	SyncFile func(*os.File) error
}

// Log is the WAL of one node and one stream.
type Log struct {
	dir  string
	opt  Options
	mu   sync.Mutex
	cur  *os.File
	seg  uint64 // the segment cur is open on
	off  int64  // the end of cur
	dur  int64  // the offset of cur that an fsync has covered
	size int64  // bytes of every segment
	// damaged is the bytes Open cut that were not a torn tail: a record that fails its check with whole data behind it (see Damaged).
	damaged int64
	// wait are the tickets of appends that no fsync has covered yet.
	wait   []chan error
	closed bool
}

func segName(n uint64) string { return fmt.Sprintf("%012d%s", n, segSuffix) }

func parseSeg(name string) (uint64, bool) {
	if !strings.HasSuffix(name, segSuffix) {
		return 0, false
	}
	n, err := strconv.ParseUint(strings.TrimSuffix(name, segSuffix), 10, 64)
	return n, err == nil
}

// segments lists the segment numbers of dir, oldest first, and their sizes.
func segments(dir string) (nums []uint64, sizes map[uint64]int64, err error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	sizes = map[uint64]int64{}
	for _, e := range ents {
		n, ok := parseSeg(e.Name())
		if !ok || !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		nums = append(nums, n)
		sizes[n] = info.Size()
	}
	sort.Slice(nums, func(i, j int) bool { return nums[i] < nums[j] })
	return nums, sizes, nil
}

// Open opens or creates the log in dir. A torn tail of the newest segment (the record a crash left half written, or one whose
// CRC fails at its very end) is cut here: every record after the first bad one of that segment is gone, which is the same
// answer the reader would give, and no append lands behind garbage.
func Open(dir string, opt Options) (*Log, error) {
	if opt.SegmentBytes <= 0 {
		opt.SegmentBytes = SegmentBytes
	}
	if opt.SyncBytes <= 0 {
		opt.SyncBytes = SyncBytes
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	nums, sizes, err := segments(dir)
	if err != nil {
		return nil, err
	}
	l := &Log{dir: dir, opt: opt}
	for _, n := range nums {
		l.size += sizes[n]
	}
	if len(nums) == 0 {
		if err := l.newSegment(1); err != nil {
			return nil, err
		}
		SyncDir(filepath.Dir(dir)) // the directory of a new log is itself an entry that a power loss can lose
		return l, nil
	}
	last := nums[len(nums)-1]
	valid, damaged, err := validPrefix(filepath.Join(dir, segName(last)), sizes[last])
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, segName(last)), os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	if valid < sizes[last] {
		if damaged {
			l.damaged = sizes[last] - valid
		}
		if err := f.Truncate(valid); err != nil {
			_ = f.Close()
			return nil, err
		}
		l.size -= sizes[last] - valid
	}
	if _, err := f.Seek(valid, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, err
	}
	l.cur, l.seg, l.off, l.dur = f, last, valid, valid
	return l, nil
}

// validPrefix is the length of the leading run of whole, CRC-correct records of a segment file. damaged says that what follows it is
// not a torn tail: the record that failed has a whole record after it that passes its check, or more bytes follow than an unsynced tail
// can hold. A crash leaves neither (nothing after the last fsync was acknowledged), so the cut loses records the intake had acknowledged.
func validPrefix(path string, size int64) (valid int64, damaged bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false, err
	}
	defer f.Close()
	var off int64
	for {
		n, ok := recordAt(f, off)
		if ok {
			off += 8 + n
			continue
		}
		if size-off > SyncBytes+MaxBatch+headerLen {
			return off, true, nil
		}
		// The length field of a record whose body failed its CRC is right unless the flip was in the length itself.
		hdr := make([]byte, 4)
		if _, err := f.ReadAt(hdr, off); err == nil {
			if ln := int64(binary.BigEndian.Uint32(hdr)); ln >= 9 && ln <= MaxBatch+9 && off+8+ln < size {
				_, behind := recordAt(f, off+8+ln)
				return off, behind, nil
			}
		}
		return off, false, nil
	}
}

// recordAt says whether a whole, CRC-correct record starts at off, and its length field.
func recordAt(f *os.File, off int64) (int64, bool) {
	hdr := make([]byte, headerLen)
	if _, err := f.ReadAt(hdr, off); err != nil {
		return 0, false // the end, or a header torn in two
	}
	n := int64(binary.BigEndian.Uint32(hdr[0:4]))
	if n < headerLen-8 || n > MaxBatch+9 {
		return 0, false
	}
	buf := make([]byte, n)
	copy(buf, hdr[8:])
	if n > 9 {
		if _, err := f.ReadAt(buf[9:], off+headerLen); err != nil {
			return 0, false
		}
	}
	if crc32.Checksum(buf, crcTable()) != binary.BigEndian.Uint32(hdr[4:8]) {
		return 0, false
	}
	return n, true
}

// Damaged is how many bytes Open cut that were not a torn tail (see validPrefix); the caller counts and alerts. Zero in the normal case.
func (l *Log) Damaged() int64 { return l.damaged }

// SyncDir makes the entries of a directory (a file made, renamed or removed in it) durable. A file's own fsync does not promise that on
// every filesystem. It is best effort: where a directory cannot be synced (Windows) there is nothing to do.
func SyncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

func (l *Log) newSegment(n uint64) error {
	f, err := os.OpenFile(filepath.Join(l.dir, segName(n)), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	l.cur, l.seg, l.off, l.dur = f, n, 0, 0
	SyncDir(l.dir) // the new segment's entry must outlive a power loss, or acknowledged records in it would go with it
	return nil
}

// rotate ends the current segment (fsynced, so everything in it is readable) and starts the next. The caller holds mu.
//
// The next segment is created before the current one is let go: a rotation that fails (no inode, a read-only remount, a name that is
// taken) then leaves the log exactly as it was, with its segment open, so the append that asked for it is refused and the next one,
// once the cause is gone, tries again. Closing first left a closed file as the active segment and every append after it failed until the
// hub restarted (P5 11.5 item 4).
func (l *Log) rotate() error {
	if err := l.syncLocked(); err != nil {
		return err
	}
	old := l.cur
	if err := l.newSegment(l.seg + 1); err != nil {
		return err
	}
	// Everything in the old segment was fsynced above, so a failed close of it loses nothing.
	_ = old.Close()
	return nil
}

// rotateIfCurrent starts a new segment when seg is still the active one, so a reader that found damage in it can go on.
func (l *Log) rotateIfCurrent(seg uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.closed && l.seg == seg {
		_ = l.rotate()
	}
}

// Ticket is what an appender waits on for its fsync.
type Ticket chan error

// Wait blocks until the fsync that covers the append has finished, or the log ends.
func (t Ticket) Wait() error { return <-t }

// Append writes one record and returns the ticket of its fsync. A write that fails is cut off again, so the log never holds half a
// record behind its end.
func (l *Log) Append(kind Kind, received int64, batch []byte) (Ticket, error) {
	if len(batch) > MaxBatch {
		return nil, ErrTooLarge
	}
	rec := make([]byte, headerLen+len(batch))
	binary.BigEndian.PutUint32(rec[0:4], uint32(9+len(batch)))
	rec[8] = byte(kind)
	binary.BigEndian.PutUint64(rec[9:17], uint64(received))
	copy(rec[headerLen:], batch)
	binary.BigEndian.PutUint32(rec[4:8], crc32.Checksum(rec[8:], crcTable()))

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil, ErrClosed
	}
	if l.off > 0 && l.off+int64(len(rec)) > l.opt.SegmentBytes {
		if err := l.rotate(); err != nil {
			return nil, err
		}
	}
	if _, err := l.cur.WriteAt(rec, l.off); err != nil {
		_ = l.cur.Truncate(l.off)
		return nil, err
	}
	l.off += int64(len(rec))
	l.size += int64(len(rec))
	t := make(Ticket, 1)
	l.wait = append(l.wait, t)
	if l.off-l.dur >= l.opt.SyncBytes {
		_ = l.syncLocked() // the ticket carries the result
	}
	return t, nil
}

// Dirty says whether an append is waiting for its fsync.
func (l *Log) Dirty() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.wait) > 0
}

// Sync is the group fsync: one call covers every append made so far, and releases their tickets.
func (l *Log) Sync() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.syncLocked()
}

func (l *Log) syncLocked() error {
	if l.closed || len(l.wait) == 0 {
		return nil
	}
	syncFn := l.opt.SyncFile
	if syncFn == nil {
		syncFn = (*os.File).Sync
	}
	err := syncFn(l.cur)
	if err != nil {
		// Nothing after the last good fsync is trusted: cut it, so a record whose append the intake answers FULL is not also read.
		cut := l.off - l.dur
		if terr := l.cur.Truncate(l.dur); terr == nil {
			l.off, l.size = l.dur, l.size-cut
		}
	} else {
		l.dur = l.off
	}
	for _, t := range l.wait {
		t <- err
	}
	l.wait = nil
	return err
}

// Size is the bytes of every segment, for the node's quota.
func (l *Log) Size() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.size
}

// End is the position after the last record that has been made durable.
func (l *Log) End() Pos {
	l.mu.Lock()
	defer l.mu.Unlock()
	return Pos{Seg: l.seg, Off: l.dur}
}

// Release deletes the segments wholly before pos (the checkpoint has passed them), and says how many bytes it freed. The segment
// pos is in stays.
func (l *Log) Release(pos Pos) (freed int64, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	nums, sizes, err := segments(l.dir)
	if err != nil {
		return 0, err
	}
	for _, n := range nums {
		if n >= pos.Seg || n >= l.seg {
			break
		}
		if err := os.Remove(filepath.Join(l.dir, segName(n))); err != nil && !errors.Is(err, os.ErrNotExist) {
			return freed, err
		}
		freed += sizes[n]
		l.size -= sizes[n]
	}
	if freed > 0 {
		SyncDir(l.dir)
	}
	return freed, nil
}

// Unread is the bytes from pos to the end of what has been made durable: what no piece has stored yet.
func (l *Log) Unread(pos Pos) int64 {
	l.mu.Lock()
	cur, durable := l.seg, l.dur
	l.mu.Unlock()
	nums, sizes, err := segments(l.dir)
	if err != nil {
		return 0
	}
	var total int64
	for _, n := range nums {
		if n < pos.Seg {
			continue
		}
		limit := sizes[n]
		if n == cur {
			limit = durable
		}
		from := int64(0)
		if n == pos.Seg {
			from = pos.Off
		}
		total += max(0, limit-from)
	}
	return total
}

// Close syncs and closes the log. Tickets still waiting are answered.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	err := l.syncLocked()
	l.closed = true
	if cerr := l.cur.Close(); err == nil {
		err = cerr
	}
	return err
}

// Remove closes the log and deletes its directory with whatever it still holds, unread (5.3: a revoked node's WAL).
func (l *Log) Remove() error {
	l.mu.Lock()
	var waiting []chan error
	if !l.closed {
		l.closed = true
		waiting, l.wait = l.wait, nil
		_ = l.cur.Close()
	}
	l.mu.Unlock()
	// The tickets have room for one answer each, so this never blocks, but nothing is sent while the lock is held.
	for _, t := range waiting {
		t <- ErrClosed
	}
	return os.RemoveAll(l.dir)
}

// CountFrom counts the records from pos on without reading their batches or checking their CRCs, for the alert that says how many a
// dropped WAL held. A damaged length ends the count of its segment.
func (l *Log) CountFrom(pos Pos) int {
	l.mu.Lock()
	cur, durable := l.seg, l.dur
	l.mu.Unlock()
	nums, sizes, err := segments(l.dir)
	if err != nil {
		return 0
	}
	total := 0
	hdr := make([]byte, 4)
	for _, n := range nums {
		if n < pos.Seg {
			continue
		}
		limit := sizes[n]
		if n == cur {
			limit = durable
		}
		f, err := os.Open(filepath.Join(l.dir, segName(n)))
		if err != nil {
			continue
		}
		var off int64
		if n == pos.Seg {
			off = pos.Off
		}
		for off+headerLen <= limit {
			if _, err := f.ReadAt(hdr, off); err != nil {
				break
			}
			ln := int64(binary.BigEndian.Uint32(hdr))
			if ln < 9 || ln > MaxBatch+9 {
				break
			}
			total++
			off += 8 + ln
		}
		_ = f.Close()
	}
	return total
}

// EachHead calls fn with the first n bytes of the batch of every record from pos on, reading no more than that of each and checking
// no CRC: for what only needs the start of a record (the batch id the dedupe ring is seeded with). The segments are listed once. A
// damaged length ends the walk of its segment, as it ends a count.
func (l *Log) EachHead(pos Pos, n int, fn func(head []byte)) {
	l.mu.Lock()
	cur, durable := l.seg, l.dur
	l.mu.Unlock()
	nums, sizes, err := segments(l.dir)
	if err != nil {
		return
	}
	buf := make([]byte, headerLen+n)
	for _, num := range nums {
		if num < pos.Seg {
			continue
		}
		limit := sizes[num]
		if num == cur {
			limit = durable
		}
		f, err := os.Open(filepath.Join(l.dir, segName(num)))
		if err != nil {
			continue
		}
		var off int64
		if num == pos.Seg {
			off = pos.Off
		}
		for off+headerLen <= limit {
			got, err := f.ReadAt(buf, off)
			if got < headerLen && err != nil {
				break
			}
			ln := int64(binary.BigEndian.Uint32(buf[0:4]))
			if ln < 9 || ln > MaxBatch+9 || off+8+ln > limit {
				break
			}
			fn(buf[headerLen:min(int64(got), headerLen+ln-9)])
			off += 8 + ln
		}
		_ = f.Close()
	}
}

// Reader reads a log from a position, once, in order.
type Reader struct {
	l   *Log
	f   *os.File
	seg uint64
	off int64
	// nums and sizes are the listing of the directory, kept while it is good for the segment the reader is in, so that a record costs no
	// directory read; listedCur is the active segment when it was taken. A listing made while the reader's segment was the active one
	// has a size for it that has since grown, so it is taken again once the segment is no longer the active one.
	nums      []uint64
	sizes     map[uint64]int64
	listedCur uint64
	// bad is the active segment a corrupt record was found in: the reader waits at its end until a later segment exists.
	bad uint64
}

// NewReader starts reading at from. A position whose segment is gone starts at the next one that exists.
func (l *Log) NewReader(from Pos) *Reader { return &Reader{l: l, seg: from.Seg, off: from.Off} }

// Pos is where the reader stands: after the last record Next returned, or at the start of the next segment once it has moved on.
func (r *Reader) Pos() Pos { return Pos{Seg: r.seg, Off: r.off} }

// Close releases the file.
func (r *Reader) Close() {
	if r.f != nil {
		_ = r.f.Close()
		r.f = nil
	}
}

// Next returns the next durable record, io.EOF when the reader has caught up, and ErrCorrupt (once) when a record failed its check
// and the reader has gone on.
func (r *Reader) Next() (Record, error) {
	for {
		r.l.mu.Lock()
		cur, synced, closed := r.l.seg, r.l.dur, r.l.closed
		r.l.mu.Unlock()
		if closed {
			return Record{}, io.EOF
		}
		nums, sizes, err := r.listing(cur)
		if err != nil {
			return Record{}, err
		}
		if !r.settle(nums) {
			r.nums = nil
			return Record{}, io.EOF
		}
		limit := sizes[r.seg]
		if r.seg == cur {
			limit = synced
		}
		if r.off+headerLen > limit {
			if r.seg < cur && r.advance(nums) {
				continue
			}
			r.nums = nil // caught up: the next call looks at the directory again
			return Record{}, io.EOF
		}
		if r.bad == r.seg {
			// A corrupt record was met here and the segment is still the active one: wait for the next.
			if r.seg < cur && r.advance(nums) {
				continue
			}
			r.nums = nil
			return Record{}, io.EOF
		}
		rec, err := r.read(limit)
		if err == ErrCorrupt {
			r.nums = nil
			if r.seg == cur {
				r.bad = r.seg
				r.l.rotateIfCurrent(r.seg) // so the damaged segment can be released
			} else {
				r.advance(nums)
			}
			return Record{}, ErrCorrupt
		}
		return rec, err
	}
}

// listing is the segments of the directory, listed again only when the kept listing cannot be trusted for the segment the reader is in.
func (r *Reader) listing(cur uint64) ([]uint64, map[uint64]int64, error) {
	if r.nums != nil && r.sizes != nil {
		i := sort.Search(len(r.nums), func(i int) bool { return r.nums[i] >= r.seg })
		have := i < len(r.nums) && r.nums[i] == r.seg
		if have && (r.seg == cur || r.listedCur > r.seg) {
			return r.nums, r.sizes, nil
		}
	}
	nums, sizes, err := segments(r.l.dir)
	if err != nil {
		return nil, nil, err
	}
	r.nums, r.sizes, r.listedCur = nums, sizes, cur
	return nums, sizes, nil
}

// settle moves the reader to the first existing segment at or after its own, and opens it. It returns false when there is none.
func (r *Reader) settle(nums []uint64) bool {
	i := sort.Search(len(nums), func(i int) bool { return nums[i] >= r.seg })
	if i == len(nums) {
		return false
	}
	if nums[i] != r.seg {
		r.Close()
		r.seg, r.off = nums[i], 0
	}
	return true
}

// advance moves to the start of the next existing segment, if there is one.
func (r *Reader) advance(nums []uint64) bool {
	i := sort.Search(len(nums), func(i int) bool { return nums[i] > r.seg })
	if i == len(nums) {
		return false
	}
	r.Close()
	r.seg, r.off = nums[i], 0
	return true
}

func (r *Reader) read(limit int64) (Record, error) {
	if r.f == nil {
		f, err := os.Open(filepath.Join(r.l.dir, segName(r.seg)))
		if err != nil {
			return Record{}, err
		}
		r.f = f
	}
	hdr := make([]byte, headerLen)
	if _, err := r.f.ReadAt(hdr, r.off); err != nil {
		return Record{}, ErrCorrupt
	}
	n := int64(binary.BigEndian.Uint32(hdr[0:4]))
	if n < 9 || n > MaxBatch+9 || r.off+8+n > limit {
		return Record{}, ErrCorrupt
	}
	buf := make([]byte, n)
	copy(buf, hdr[8:])
	if n > 9 {
		if _, err := r.f.ReadAt(buf[9:], r.off+headerLen); err != nil {
			return Record{}, ErrCorrupt
		}
	}
	if crc32.Checksum(buf, crcTable()) != binary.BigEndian.Uint32(hdr[4:8]) {
		return Record{}, ErrCorrupt
	}
	r.off += 8 + n
	return Record{Kind: Kind(buf[0]), Received: int64(binary.BigEndian.Uint64(buf[1:9])), Batch: buf[9:], End: Pos{Seg: r.seg, Off: r.off}}, nil
}
