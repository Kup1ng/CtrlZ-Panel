package backup

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// errDiskFull stands for what a full disk answers. Nothing in the writer asks which error it was, and a test file may not import syscall.
var errDiskFull = errors.New("no space left on device")

// catalogBytes are the monthly files as they lie on the disk.
func (r *rig) catalogBytes() []byte {
	r.t.Helper()
	files, err := catalog.ReadFiles(r.env.Paths.Repo)
	if err != nil {
		r.t.Fatal(err)
	}
	return bytes.Join(files, nil)
}

// wantNoObjectThenArchived holds what must follow a segment whose line did not get onto the disk: no object, a repository that
// verifies, and a next run that archives the queued segment.
func wantNoObjectThenArchived(t *testing.T, r *rig) {
	t.Helper()
	object := filepath.Join(r.env.Paths.Repo, "wal", seg3[:8], seg3+".zst.age")
	if _, err := os.Lstat(object); !os.IsNotExist(err) {
		t.Fatalf("an object without a line is still there: %v", err)
	}
	if v := r.verify(); !v.OK() {
		t.Fatalf("verify after the failed run: %+v", v)
	}
	if rep := walRun(t, r); rep.Archived != 1 {
		t.Fatalf("the next run: %+v", rep)
	}
	if v := r.verify(); !v.OK() || v.Objects != 1 {
		t.Fatalf("verify after the next run: %+v", v)
	}
}

// BACKUPFIX-S5-1: a full repository disk takes the part of a line that fits and refuses the rest. The writer cuts that part and the
// object goes with the line that never was: left, it has no line once the next writer cuts the tail, and verify then stops the
// nightly run before retention, which is what frees the space.
//
// Mutation: Tx.write returning a failed write without cutting the file back.
func TestAWALLineCutShortByAFullDiskLeavesNothing(t *testing.T) {
	for name, keep := range map[string]func(int) int{
		"half of the line":    func(n int) int { return n / 2 },
		"all but the newline": func(n int) int { return n - 1 },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			walRun(t, r) // makes `.on` and its gap line, so the next run appends nothing but the segment's line
			r.queue(seg3, "a segment")
			before := r.catalogBytes()
			r.env.writeFile = func(f *os.File, b []byte) (int, error) {
				n, err := f.Write(b[:keep(len(b))])
				if err != nil {
					return n, err
				}
				return n, errDiskFull
			}
			if _, err := r.env.WALRun(testCtx()); !errors.Is(err, errDiskFull) {
				t.Fatalf("a full disk: %v", err)
			}
			r.env.writeFile = nil
			if got := r.catalogBytes(); !bytes.Equal(got, before) {
				t.Fatalf("a piece of the line stayed in the catalog: %q", got[min(len(before), len(got)):])
			}
			wantNoObjectThenArchived(t, r)
		})
	}
}

// BACKUPFIX-S5-1, the other half: a piece of a line that could not be cut back stays in the file (here the sync seam leaves one). It
// is still no line, so it keeps no object, and it does not make the catalog unreadable to the writer that has to decide that.
//
// Mutation: fileLines parsing what follows the last newline of the newest file (half a line does not parse, so the object is kept as
// one that may be named; a line without its newline parses, so the object is kept as one that is).
func TestAPieceOfALineThatStayedKeepsNoObject(t *testing.T) {
	for name, cut := range map[string]int64{"part of the line": 100, "only the newline is missing": 1} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			walRun(t, r)
			r.queue(seg3, "a segment")
			r.env.syncFile = func(f *os.File) error {
				st, err := f.Stat()
				if err != nil {
					return err
				}
				if err := os.Truncate(f.Name(), st.Size()-cut); err != nil {
					return err
				}
				return errDiskFull
			}
			if _, err := r.env.WALRun(testCtx()); !errors.Is(err, errDiskFull) {
				t.Fatalf("a full disk: %v", err)
			}
			r.env.syncFile = nil
			if b := r.catalogBytes(); len(b) == 0 || b[len(b)-1] == '\n' {
				t.Fatal("this test left no unfinished line")
			}
			wantNoObjectThenArchived(t, r)
		})
	}
}

// The reader of the newest months holds no lock and cuts nothing, so it can meet a line without its newline that no writer has cut
// yet. Taken for a line, it makes the queued segment a duplicate: the plain copy is deleted, the next writer cuts the line, and the
// segment is in no chain at all.
//
// Mutation: recentLines parsing what follows the last newline of the newest file.
func TestAnUnfinishedLineDoesNotMakeItsSegmentADuplicate(t *testing.T) {
	r := newRig(t)
	walRun(t, r)
	r.queue(seg3, "a segment")
	walRun(t, r)
	names, err := catalog.ListFiles(r.env.Paths.Repo)
	if err != nil {
		t.Fatal(err)
	}
	newest := filepath.Join(r.env.Paths.Repo, names[len(names)-1])
	st, err := os.Stat(newest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(newest, st.Size()-1); err != nil {
		t.Fatal(err)
	}
	r.queue(seg3, "a segment") // the run that wrote the line died before it removed the plain copy
	if rep := walRun(t, r); rep.Archived != 1 || rep.Duplicates != 0 {
		t.Fatalf("report: %+v", rep)
	}
	if v := r.verify(); !v.OK() || v.Objects != 1 {
		t.Fatalf("verify: %+v", v)
	}
}
