//go:build linux

package hostcli

import (
	"context"
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

// dbRunner answers the statements `backup init --new --no-chain` sends through `host-backup.sh psql`; every other call succeeds and says nothing,
// so the base that follows fails.
type dbRunner struct{}

func (dbRunner) Run(context.Context, string, ...string) ([]byte, error) { return nil, nil }

func (dbRunner) RunStdin(_ context.Context, in io.Reader, _ string, args ...string) ([]byte, error) {
	if in == nil || len(args) != 2 || args[1] != "psql" {
		return nil, nil
	}
	b, _ := io.ReadAll(in)
	switch sql := string(b); {
	case strings.Contains(sql, "system_identifier"):
		return []byte("7512345678901234567\n"), nil
	case strings.Contains(sql, "pg_control_checkpoint"):
		return []byte("2\n"), nil
	case strings.Contains(sql, "system.restore"):
		return []byte(`{"to": 0, "timeline": 2, "parent": 1, "fork_lsn_hi": 0, "fork_lsn_lo": 5, "stopped_at": 100, "promoted_at": 200, "head_id": 7}` + "\n"), nil
	}
	return nil, nil
}

// The command end to end, with the answer on standard input: the repository moves, the verify key of the new one is printed, and a base that
// fails is said and fails the command. Mutations: the answer is not read from standard input, or a failed base exits 0.
func TestBackupInitNewNoChainThroughTheCommand(t *testing.T) {
	e, ops := restoreEnv(t)
	e.Backup.Run = dbRunner{}
	// A server that has no pull account at first, and has it once it was made. `made` counts the calls that make it or set it right.
	made, asked := 0, 0
	e.Backup.CreatePullAccount = func(context.Context) (int, error) { made++; return -1, nil }
	e.Backup.PullGroup = func(context.Context) (int, error) {
		asked++
		if made == 0 {
			return -1, backup.ErrNoPullAccount
		}
		return -1, nil
	}
	root := filepath.Dir(ops)
	rdir := filepath.Join(root, "keys")
	if _, err := backup.Keygen(rdir, nil); err != nil {
		t.Fatal(err)
	}
	recips := filepath.Join(rdir, "recipients.txt")
	if code, _, errText := runCLI(t, e, "backup", "init", "--recipients", recips); code != ExitOK {
		t.Fatalf("init: %d %q", code, errText)
	}
	// Mutation: `backup init` never makes the account of a new server.
	if made != 1 {
		t.Fatalf("the first init made the account %d times", made)
	}
	// A second init of a repository with no line yet is the same init. Mutation: it, init --new or a refused run sets an existing account right,
	// which gives the login back to one that the operator disabled.
	asked = 0
	if code, _, errText := runCLI(t, e, "backup", "init", "--recipients", recips); code != ExitOK || asked == 0 || made != 1 {
		t.Fatalf("a second init: exit %d %q, asked %d times, the account was made %d times", code, errText, asked, made)
	}
	asked = 0
	e.Stdin = strings.NewReader("no\n")
	if code, _, errText := runCLI(t, e, "backup", "init", "--new", "--no-chain"); code != ExitFailed || !strings.Contains(errText, "nothing changed") {
		t.Fatalf("answered no: %d %q", code, errText)
	}
	if asked != 0 || made != 1 {
		t.Fatalf("a refused run asked for the group %d times and made the account %d times", asked, made)
	}
	retired := e.Backup.Paths.Repo + ".1"
	if _, err := os.Lstat(retired); err == nil {
		t.Fatal("the repository moved without a yes")
	}
	e.Stdin = strings.NewReader("yes\n")
	code, out, errText := runCLI(t, e, "backup", "init", "--new", "--no-chain")
	if code != ExitFailed || !strings.Contains(errText, "the first base failed") {
		t.Fatalf("a failed base: %d %q", code, errText)
	}
	if asked == 0 || made != 1 {
		t.Fatalf("init --new on a server with an account: asked %d times, made it %d times", asked, made)
	}
	for _, want := range []string{retired, "1 restore lines", "ctrlz-catalog-pub1 ", "--accept chain"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output does not say %q: %s", want, out)
		}
	}
	if _, err := os.Lstat(retired); err != nil {
		t.Fatalf("the old repository: %v", err)
	}
}

// An earlier repository that does not read fails the nightly run without ending it: the steps after it still run, and the old repository is named
// once it is older than the longest keep time. Mutation: the run returns at the aging error.
func TestNightlyGoesOnPastAnEarlierRepositoryThatDoesNotRead(t *testing.T) {
	r := newScheduleRig(t)
	r.init(t)
	// The nightly run needs a line to verify.
	if err := os.WriteFile(filepath.Join(r.p.WALArchive, "000000010000000000000003"), []byte("segment"), 0o640); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := runCLI(t, r.env, unitArgs(t, "wal")...); code != ExitOK {
		t.Fatalf("the first wal run: exit %d, %q", code, errs)
	}
	broken := r.p.Repo + ".1"
	if err := os.MkdirAll(broken, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(broken, ".pull-state.json"), []byte("{"), 0o640); err != nil {
		t.Fatal(err)
	}
	// The weekly secrets set is what follows the aging; without a secrets directory it is left out, so one is made.
	r.p.SecretsDir = filepath.Join(t.TempDir(), "secrets")
	r.env.Backup.Paths = r.p
	if err := os.MkdirAll(r.p.SecretsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.p.SecretsDir, "pg_admin_password"), []byte("x"), 0o400); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runCLI(t, r.env, unitArgs(t, "nightly")...)
	if code != ExitFailed || !strings.Contains(errs, "aging the earlier repositories") {
		t.Fatalf("exit %d, out %q, err %q", code, out, errs)
	}
	if sets, err := os.ReadDir(filepath.Join(r.p.Repo, "secrets")); err != nil || len(sets) == 0 {
		t.Fatalf("the secrets set was not made after the aging failed: %v (%q)", err, errs)
	}
	if !strings.Contains(out, broken+" is an earlier copy from more than 35 days ago") {
		t.Fatalf("the earlier repository is not named: %q", out)
	}
}

// While a `backup init --new` is unfinished, `restore full` is refused before anything stops: its step 3 writes the catalog, which is shut.
// Mutation: the check is left out, and the restore fails at step 3 with the services already stopped.
// A restore from a chain that another key ends would sign on it with this server's key, and nothing after would verify: it is refused before
// restore.json. Mutations: without the check the run reaches --confirm; a check that compares with verify.pub instead of sign.key refuses the second
// case as well or passes the first.
func TestRestoreFullRefusesARepoSignedByAnotherKey(t *testing.T) {
	e, ops := restoreEnv(t)
	c := newR7Chain(t, filepath.Join(t.TempDir(), "repo"))
	other, err := catalog.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(e.Backup.Paths.Conf, 0o700); err != nil {
		t.Fatal(err)
	}
	signKey := filepath.Join(e.Backup.Paths.Conf, "sign.key")
	if err := os.WriteFile(signKey, other.Text(), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--repo", c.repo, "--verify-key", c.vk, "--last-worked", r7Typed(c)}
	host := &r7Host{data: t.TempDir()}
	res := r7Full(t, e, host, args...)
	if res.code != ExitFailed || !strings.Contains(res.err, "another signing key") {
		t.Fatalf("another key: exit %d %q", res.code, res.err)
	}
	if _, err := os.Stat(restore.Path(ops)); err == nil {
		t.Fatal("a refusal wrote restore.json")
	}
	// The chain's own key: the run goes on to the confirm.
	if err := os.WriteFile(signKey, c.w.Signer.Text(), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := r7Full(t, e, host, args...); res.code != ExitUsage || !strings.Contains(res.err, "--confirm") {
		t.Fatalf("the chain's own key: exit %d %q", res.code, res.err)
	}
}

func TestRestoreFullRefusesWhileANewRepositoryIsHalfMade(t *testing.T) {
	e, ops := restoreEnv(t)
	if err := os.WriteFile(filepath.Join(ops, "reinit.json"), []byte(`{"phase":"swap","sysid":"1","new_key":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errText := runRestoreCLI(t, e, RestoreDeps{}, "full", "--last-worked", "2026-12-01T10:00:00Z")
	if code != ExitFailed || !strings.Contains(errText, "backup init --new") {
		t.Fatalf("%d %q", code, errText)
	}
}
