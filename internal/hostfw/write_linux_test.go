//go:build linux

package hostfw

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A worker that ran foreign code, or anything else, may leave a FIFO where the file belongs. Opening it for writing would
// block until a reader comes, so the loop would stop for good. Mutation: writing into the target (os.WriteFile on it) hangs
// here; rename replaces the FIFO.
func TestWriteFileReplacesAFIFOWithoutOpeningIt(t *testing.T) {
	dir := t.TempDir()
	if out, err := exec.Command("mkfifo", filepath.Join(dir, FileName)).CombinedOutput(); err != nil {
		t.Fatalf("mkfifo: %v\n%s", err, out)
	}
	if Intact(dir) {
		t.Fatal("a FIFO is no intact file")
	}
	done := make(chan error, 1)
	go func() { done <- WriteFile(dir, []byte("after the fifo")) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the write did not return: the FIFO was opened")
	}
	if !Intact(dir) || read(t, dir) != "after the fifo" {
		t.Fatal("the FIFO still stands at the name")
	}
	only(t, dir)
}

const fullDiskDir = "CTRLZ_TEST_FULL_DISK_DIR"

// A write the kernel cuts short must leave the last good file and no temporary one. The kernel's file size limit stands in
// for a full disk: the same write(2) fails part way, in a real file system, and it needs no root. The limit is a property of
// the process, so the write runs in a child of this test binary, under a shell that sets it. Mutation: writing straight into
// the target truncates the good file; dropping the removal on failure leaves the temporary one.
func TestWriteFileOnAFullDiskKeepsTheLastFile(t *testing.T) {
	if dir := os.Getenv(fullDiskDir); dir != "" {
		// The text of EFBIG, so that a write refused for another reason does not pass for a full disk.
		if err := WriteFile(dir, make([]byte, 4096)); err == nil || !strings.Contains(err.Error(), "file too large") {
			t.Fatalf("the write over the limit gave %v", err)
		}
		return
	}
	const good = "the last good file"
	dir := t.TempDir()
	if err := WriteFile(dir, []byte(good)); err != nil {
		t.Fatal(err)
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	// One block is 512 or 1024 bytes, by the shell: under the child's 4096 either way. XFSZ is ignored so that the write
	// returns its error.
	cmd := exec.Command(sh, "-c", `trap "" XFSZ; ulimit -f 1; exec "$@"`, "sh", os.Args[0], "-test.run=^TestWriteFileOnAFullDiskKeepsTheLastFile$", "-test.v")
	cmd.Env = append(os.Environ(), fullDiskDir+"="+dir)
	out, err := cmd.CombinedOutput()
	// The PASS line says the child ran the test: a pattern that matches nothing exits 0 too.
	if err != nil || !strings.Contains(string(out), "--- PASS: TestWriteFileOnAFullDisk") {
		t.Fatalf("the child: %v\n%s", err, out)
	}
	if got := read(t, dir); got != good {
		t.Fatalf("the file is now %q", got)
	}
	only(t, dir)
}
