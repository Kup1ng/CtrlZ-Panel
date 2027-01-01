//go:build unix

package hubtrust_test

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubtrust"
)

func gidOf(t *testing.T, path string) int {
	t.Helper()
	gid, ok := hubtrust.GroupOf(path)
	if !ok {
		t.Fatal("the group of the file cannot be read")
	}
	return gid
}

// GP-r1-8: the key is replaced by a rename, a new inode, so the group an operator gave chrony must be carried over or chrony
// cannot read the renewed key and the nodes lose their time source.
func TestNTSKeyKeepsItsGroupWhenRewritten(t *testing.T) {
	now := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	n := newNTS(t, now, &alerts{})
	if _, err := n.Ensure(t.Context()); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(n.Dir, hubtrust.NTSKeyFile)
	// A group the process may hand on: any supplementary group other than the current one, or any id when running as root.
	want := -1
	groups, _ := os.Getgroups()
	for _, g := range groups {
		if g != gidOf(t, key) {
			want = g
			break
		}
	}
	if want < 0 && os.Geteuid() == 0 {
		want = 4242
	}
	if want < 0 {
		t.Skip("no second group to give the key")
	}
	if err := os.Chown(key, -1, want); err != nil {
		t.Skipf("cannot change the group: %v", err)
	}
	// A new node CA orphans the leaf: it is renewed.
	n.CA = newCA(t, now)
	if wrote, err := n.Ensure(t.Context()); err != nil || !wrote {
		t.Fatalf("renewal: wrote %v, err %v", wrote, err)
	}
	if got := gidOf(t, key); got != want {
		t.Errorf("the renewed key has group %d, want %d", got, want)
	}
}

// GP-r2-2: the hub in its container may hand a file only to a group it belongs to, so the chown of a renewed key to the group an
// operator gave chrony can fail. That must be said in the log at the write (before the restart that follows it), without a path or
// a group id, and the renewal must still go through.
func TestNTSKeyThatLosesItsGroupIsLogged(t *testing.T) {
	now := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	var buf bytes.Buffer
	n := newNTS(t, now, &alerts{})
	n.Log = slog.New(slog.NewTextHandler(&buf, nil))
	if _, err := n.Ensure(t.Context()); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != 0 {
		t.Fatalf("a first write logged %q", buf.String())
	}
	// With the real chown a renewal hands the key to the group it already has, which always works: no warning.
	n.CA = newCA(t, now)
	if wrote, err := n.Ensure(t.Context()); err != nil || !wrote {
		t.Fatalf("renewal: wrote %v, err %v", wrote, err)
	}
	if buf.Len() != 0 {
		t.Fatalf("a renewal that kept the group logged %q", buf.String())
	}
	n.SetChgrp(func(string, int, int) error { return os.ErrPermission })
	n.CA = newCA(t, now)
	if wrote, err := n.Ensure(t.Context()); err != nil || !wrote {
		t.Fatalf("renewal with a refused chown: wrote %v, err %v", wrote, err)
	}
	out := buf.String()
	if !strings.Contains(out, "group") || !strings.Contains(out, "WARN") {
		t.Errorf("the lost group is not warned about: %q", out)
	}
	if strings.Contains(out, n.Dir) || strings.Contains(out, hubtrust.NTSKeyFile) {
		t.Errorf("the warning names a path: %q", out)
	}
}

// O2b-r2-4: in a setgid directory (the operator's /etc/chrony/ctrlz-nts, 2750, group _chrony) a new file already has the directory's
// group. A key moved in from the old location has the hub's group, and handing that group on to the renewed key would override the
// directory's, so chrony could no longer read it, with no warning (the hub may always give its own group).
//
// Fails if: keepGroup chowns the fresh file to the old key's group in a setgid directory.
func TestNTSKeyInASetgidDirectoryKeepsTheDirectorysGroup(t *testing.T) {
	now := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	var buf bytes.Buffer
	n := newNTS(t, now, &alerts{})
	n.Log = slog.New(slog.NewTextHandler(&buf, nil))
	if _, err := n.Ensure(t.Context()); err != nil {
		t.Fatal(err)
	}
	// os.ModeSetgid, not the octal 0o2000: Go reads only the permission bits of a plain number, so 0o2750 asked for 0750 and the
	// bit was never set (red-2 of run 47435380011 skipped here as "the file system drops it").
	if err := os.Chmod(n.Dir, 0o750|os.ModeSetgid); err != nil {
		t.Skipf("cannot set the setgid bit here: %v", err)
	}
	if fi, err := os.Stat(n.Dir); err != nil || fi.Mode()&os.ModeSetgid == 0 {
		t.Skip("this file system drops the setgid bit")
	}
	var chowned []string
	n.SetChgrp(func(p string, _, _ int) error { chowned = append(chowned, p); return nil })
	n.CA = newCA(t, now)
	if wrote, err := n.Ensure(t.Context()); err != nil || !wrote {
		t.Fatalf("renewal: wrote %v, err %v", wrote, err)
	}
	if len(chowned) != 0 {
		t.Errorf("the renewed file was chowned to the group of the one it replaced in a setgid directory: %v", chowned)
	}
	if buf.Len() != 0 {
		t.Errorf("a renewal in a setgid directory logged %q", buf.String())
	}
}

// p6-ops 9.4: every file of the NTS directory is 0640, which `ctrlz doctor` checks (GitHub run 51702224912: "nts.crt: mode 0644, want 0640").
// The mark of an owed alert is such a file too, for as long as the database does not take the alert.
//
// Fails if: a write uses another mode, or a leaf that an older hub wrote keeps its 0644 until the renewal, years later.
func TestNTSFilesHaveTheModeTheDoctorChecks(t *testing.T) {
	now := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	n := newNTS(t, now, &flaky{fail: 1})
	check := func(when string, want int) {
		t.Helper()
		ents, err := os.ReadDir(n.Dir)
		if err != nil || len(ents) != want {
			t.Fatalf("%s: %d files, want %d (%v)", when, len(ents), want, err)
		}
		for _, e := range ents {
			fi, err := e.Info()
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0o640 {
				t.Errorf("%s: %s has mode %04o, want 0640", when, e.Name(), fi.Mode().Perm())
			}
		}
	}
	if _, err := n.Ensure(t.Context()); err == nil {
		t.Fatal("an alert that was not stored was no error")
	}
	check("with the alert owed", 3)
	if err := os.Chmod(filepath.Join(n.Dir, hubtrust.NTSCertFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if wrote, err := n.Ensure(t.Context()); err != nil || wrote {
		t.Fatalf("a good leaf: wrote %v, err %v", wrote, err)
	}
	check("after a pass over an older hub's leaf", 2)
}
