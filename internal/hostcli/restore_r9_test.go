package hostcli

import (
	"os"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

// TestARestoreToATimeIsRefusedBeforeItStartsWhenNoDatabaseOfThisSystemGivesTheFacts (C1R-R3-1), through restoreFull: `--to` on a new server (no data directory, or the
// fresh cluster `install --restore` made, another system identifier) has no facts for step 8, and the run used to extract, recover and verify and then fail at step 8 on
// every resume, with `restore abort` refused. It is refused now with nothing changed and restore.json not written, with the way out in the message; a restore to the end
// of the WAL on the same host goes on to its confirm, and so does `--to` on a host whose database is the system's own. Mutation: without factsSourceProblem the first
// call reaches the confirm.
func TestARestoreToATimeIsRefusedBeforeItStartsWhenNoDatabaseOfThisSystemGivesTheFacts(t *testing.T) {
	e, ops := restoreEnv(t)
	c := newR7Chain(t, e.Backup.Paths.Repo)
	to := c.walAt.UTC().Format(catalog.TimeLayout)
	args := []string{"--verify-key", c.vk, "--last-worked", r7Typed(c)}

	newServer := &r7Host{data: t.TempDir(), owner: false}
	res := r7Full(t, e, newServer, append(args, "--to", to)...)
	if res.code != ExitFailed || !strings.Contains(res.err, "has no database of this system") || !strings.Contains(res.err, "leave out --to") || !strings.Contains(res.err, "nothing was changed") {
		t.Fatalf("--to on a new server: exit %d %q", res.code, res.err)
	}
	// Not even a typed confirmation gets it through.
	if res := r7Full(t, e, newServer, append(args, "--to", to, "--confirm", to)...); res.code != ExitFailed || newServer.drains != 0 {
		t.Fatalf("--to with --confirm: exit %d, %d drains: %q", res.code, newServer.drains, res.err)
	}
	if _, err := os.Stat(restore.Path(ops)); err == nil {
		t.Fatal("a refusal wrote restore.json")
	}
	// The end of the WAL needs no facts from elsewhere.
	if res := r7Full(t, e, newServer, args...); res.code != ExitUsage || !strings.Contains(res.err, "--confirm") {
		t.Fatalf("the end of the WAL on a new server: exit %d %q", res.code, res.err)
	}
	// A database that is the system's own gives them.
	own := &r7Host{data: t.TempDir(), owner: true}
	if res := r7Full(t, e, own, append(args, "--to", to)...); res.code != ExitUsage || !strings.Contains(res.err, "--confirm") {
		t.Fatalf("--to over the system's own database: exit %d %q", res.code, res.err)
	}
}

// TestTheRefusalToReuseAServerRepositoryNamesTheOnlyWorkingRemedy (C1R-SEC-r3-1): emptying the directory is no remedy, since the per-minute WAL run starts a chain in an
// empty directory that exists. The text says to move it aside and to name the moved directory.
func TestTheRefusalToReuseAServerRepositoryNamesTheOnlyWorkingRemedy(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/catalog-202612.jsonl", []byte("{}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	err := anchorRepoProblem(t.TempDir(), dir, 0)
	if err == nil || strings.Contains(err.Error(), "empty it") || !strings.Contains(err.Error(), "must not exist") || !strings.Contains(err.Error(), "--repo") {
		t.Fatalf("%v", err)
	}
}
