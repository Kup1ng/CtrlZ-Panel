package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestAdminName: the binary is the admin command line when it was started under
// the name ctrlz-admin, the symlink the image carries (spec 17.1).
func TestAdminName(t *testing.T) {
	for argv0, want := range map[string]bool{
		"ctrlz-admin":                true,
		"/usr/local/bin/ctrlz-admin": true,
		"ctrlz-admin.exe":            true,
		"ctrlz":                      false,
		"/usr/local/bin/ctrlz":       false,
		"ctrlz-admin-not":            false,
		"":                           false,
	} {
		if got := adminName(argv0); got != want {
			t.Errorf("adminName(%q) = %v, want %v", argv0, got, want)
		}
	}
}

// TestRootIsACommand: `ctrlz root` reaches the offline tool (p6-ops 4.2). A key is made through it, with the override of
// the online refusal because a CI runner has a Docker socket; an unwired command would end 2, as an unknown role does.
func TestRootIsACommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k")
	if got := run([]string{"root", "keygen", "--out", path, "--i-understand-online"}); got != 0 {
		t.Fatalf("ctrlz root keygen exited %d", got)
	}
	if _, err := os.Stat(path + ".pub"); err != nil {
		t.Errorf("no public half: %v", err)
	}
	if got := run([]string{"root"}); got != 2 {
		t.Errorf("ctrlz root with no command exited %d, want 2", got)
	}
}
