package hostops

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/upgradescript"
)

// The script is written before it is used, from the bytes this binary embeds, and the verb runs on the release directory it is given: the
// tool of release N must be able to drive the files of N-1 (10.9 item 6). A script left from an older tool is replaced, not trusted.
// Mutation: running a script that is already on disk, or one from the release, fails the byte comparison.
func TestUpgradeScriptIsWrittenBeforeEachUse(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, upgradescript.Name)
	if err := os.WriteFile(path, []byte("echo old tool\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	r := &shRunner{}
	r.out = ""
	us := UpgradeScript{Run: r, Dir: dir}
	if err := us.Do(context.Background(), "migrate", "/opt/ctrlz/releases/26.11.0"); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, upgradescript.Text()) {
		t.Fatalf("the script on disk is not the embedded one (%v)", err)
	}
	want := []string{"sh", path, "migrate", "/opt/ctrlz/releases/26.11.0"}
	if len(r.calls) != 1 || len(r.calls[0]) != len(want) {
		t.Fatalf("calls %v", r.calls)
	}
	for i := range want {
		if r.calls[0][i] != want[i] {
			t.Errorf("argument %d is %q, want %q", i, r.calls[0][i], want[i])
		}
	}
	if err := us.Do(context.Background(), "image-rm", "/opt/ctrlz/releases/26.11.0", "ctrlz/panel:26.10.0"); err != nil || r.calls[1][len(r.calls[1])-1] != "ctrlz/panel:26.10.0" {
		t.Errorf("image-rm: %v, %v", err, r.calls)
	}
}
