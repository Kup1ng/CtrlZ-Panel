package hostcli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

// BACKUPFIX-C1-2: on a new server a restore with --repo copies the catalog into the server's repository and writes its `restore` line there. A
// second restore given the same copy again would not see that line, would take the same timeline and collide with what the first one archived. It is
// refused before anything is written, and the refusal says what to do instead.
//
// Mutation: restoreFull without laterRestoreProblem (the plan is then asked to be confirmed).
func TestRestoreFromACopyIsRefusedAfterARestoreOfThisServer(t *testing.T) {
	off := t.TempDir()
	copyOf := newR7Chain(t, filepath.Join(off, "repo"))
	e, ops := restoreEnv(t)
	server := e.Backup.Paths.Repo
	if err := os.MkdirAll(server, 0o750); err != nil {
		t.Fatal(err)
	}
	// The server's repository as the first restore left it: the files of the copy, and after them the restore line that the copy never gets.
	names, err := catalog.ListFiles(copyOf.repo)
	if err != nil {
		t.Fatal(err)
	}
	data, err := catalog.ReadFiles(copyOf.repo)
	if err != nil {
		t.Fatal(err)
	}
	for i, n := range names {
		if err := os.WriteFile(filepath.Join(server, filepath.Base(n)), data[i], 0o640); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"--repo", copyOf.repo, "--verify-key", copyOf.vk, "--last-worked", r7Typed(copyOf)}
	host := &r7Host{data: t.TempDir()}
	// The same files without a restore line are no reason to refuse: a run that was stopped after its copy goes on.
	if res := r7Full(t, e, host, args...); res.code != ExitUsage || !strings.Contains(res.err, "--confirm") {
		t.Fatalf("a server repository that holds the copy's lines: exit %d %q", res.code, res.err)
	}
	w := *copyOf.w
	w.Dir = server
	stamp := copyOf.now.Add(time.Minute).UTC().Format(catalog.TimeLayout)
	if _, err := w.Append(context.Background(), catalog.Line{Kind: catalog.KindRestore, SysID: "7512345678901234567", Time: stamp,
		Restore: &catalog.RestoreInfo{Timeline: 2, Parent: 1, ForkLSN: "0/5000000", StoppedAt: stamp, PromotedAt: stamp}}); err != nil {
		t.Fatal(err)
	}
	res := r7Full(t, e, host, args...)
	if res.code != ExitFailed || !strings.Contains(res.err, "records 1 restore(s)") || !strings.Contains(res.err, "without --repo") ||
		!strings.Contains(res.err, "do not merge") || !strings.Contains(res.err, "--last LINE:HASH") ||
		!strings.Contains(res.err, "nothing was changed") {
		t.Fatalf("a second restore from the copy: exit %d %q", res.code, res.err)
	}
	if _, err := os.Stat(restore.Path(ops)); err == nil {
		t.Fatal("a refusal wrote restore.json")
	}
	// A copy that has the line as well, made after that restore, is as good as the server's own.
	if n, err := restore.RestoresNotIn(server, []catalog.Line{{Kind: catalog.KindRestore,
		Restore: &catalog.RestoreInfo{Timeline: 2, StoppedAt: stamp, PromotedAt: stamp}}}); err != nil || n != 0 {
		t.Fatalf("the same restore in the chain of --repo: %d %v", n, err)
	}
}
