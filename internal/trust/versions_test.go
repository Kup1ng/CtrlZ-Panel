package trust

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestUpdateVersionsIsAtomicAndKeepsOtherFields holds the promises of UpdateVersions. Mutations: write a fresh Versions{} instead of the
// one that was read and Node comes back 0; replace a file that does not decode by a default and the damaged-file check fails; leave the
// temporary file behind and the leftover check fails.
func TestUpdateVersionsIsAtomicAndKeepsOtherFields(t *testing.T) {
	dir := t.TempDir()
	if err := UpdateVersions(dir, func(v *Versions) { v.Panel = "26.12.0"; v.Node = 202612041200; v.OSDebs = 7 }); err != nil {
		t.Fatal(err)
	}
	if err := UpdateVersions(dir, func(v *Versions) { v.Panel = "26.12.1" }); err != nil {
		t.Fatal(err)
	}
	got, err := ReadVersions(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.Panel != "26.12.1" || got.Node != 202612041200 || got.OSDebs != 7 || got.RebootRequired {
		t.Fatalf("a change of the panel version must keep the others: %+v", got)
	}
	if err := UpdateVersions(dir, func(v *Versions) { v.RebootRequired = true }); err != nil {
		t.Fatal(err)
	}
	if got, _ = ReadVersions(dir); got.Panel != "26.12.1" || !got.RebootRequired {
		t.Fatalf("%+v", got)
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("a temporary file is left: %s", e.Name())
		}
	}
	fi, err := os.Stat(filepath.Join(dir, VersionsFile))
	if err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o644) {
		t.Errorf("the file is read by the admin container: %v %v", fi, err)
	}
	// A file that does not decode is an error and is not replaced by a default.
	if err := os.WriteFile(filepath.Join(dir, VersionsFile), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := UpdateVersions(dir, func(v *Versions) { v.Panel = "x" }); err == nil {
		t.Error("a damaged versions.json must stop the update, not be overwritten")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, VersionsFile)); string(b) != "{not json" {
		t.Errorf("the damaged file was replaced: %q", b)
	}
	if err := UpdateVersions(dir, nil); err == nil {
		t.Error("nil change")
	}
}
