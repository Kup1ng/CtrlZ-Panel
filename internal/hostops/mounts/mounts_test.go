package mounts

import (
	"errors"
	"runtime"
	"testing"
)

const table = `22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
41 22 8:17 / /var/backups/ctrlz/repo rw - ext4 /dev/sdb1 rw
42 22 8:1 /srv/x /var/lib/ctrlz-copy rw - ext4 /dev/sda1 rw
43 22 0:40 / /mnt/a\040b/repo/wal rw - tmpfs tmpfs rw
`

// Mutations: the fourth field is read instead of the fifth; a bind mount of the same disk is skipped; a mount below the directory is not seen; a
// sibling that shares a prefix counts.
func TestWithin(t *testing.T) {
	for _, c := range []struct{ dir, want string }{
		{"/var/backups/ctrlz/repo", "/var/backups/ctrlz/repo"},
		{"/var/lib/ctrlz-copy", "/var/lib/ctrlz-copy"},
		{"/mnt/a b/repo", "/mnt/a b/repo/wal"},
		{"/var/backups/ctrlz/rep", ""},
		{"/var/backups/ctrlz/repo.1", ""},
		{"/srv/x", ""},
	} {
		if got := within([]byte(table), c.dir); got != c.want {
			t.Errorf("%s: %q, want %q", c.dir, got, c.want)
		}
	}
}

// A table that does not read is an error, never "no mount". Mutation: the error is dropped and the caller renames.
func TestPointFailsWhenTheTableDoesNotRead(t *testing.T) {
	if _, err := Point(func() ([]byte, error) { return nil, errors.New("no") }, "/x"); err == nil {
		t.Fatal("no error")
	}
}

// The real table of the kernel, which a made one cannot stand for: /proc is a mount point on every Linux, and a fresh directory is not.
// Mutation: the table is read from another file, or its format is read wrong.
func TestPointAgainstTheKernel(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("only Linux has the mount table")
	}
	if p, err := Point(nil, "/proc"); err != nil || p == "" {
		t.Fatalf("/proc: %q %v", p, err)
	}
	if p, err := Point(nil, t.TempDir()); err != nil || p != "" {
		t.Fatalf("a new directory: %q %v", p, err)
	}
}
