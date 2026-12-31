package hostcli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

// A restore that found no repository (the doubtful one was moved aside, then --repo COPY) makes one that is root's alone, and nothing else
// would give it back to the pull account: every later pull of the off-site machine would be refused (BACKUPFIX-C3-3). It does so only
// where the off-site copy was set up on this server, and it looks the group up without touching the account, which the operator may
// have disabled (BACKUPFIX-S4-1). A group that is gone is told with the command that makes it again.
//
// Mutations: finishRestore not sharing the repository, sharing it on a server that has no key line, running the verb that sets the
// account right (it gives a disabled account its shell back), or saying nothing when the group is not there.
func TestARestoreGivesTheRepositoryBackToThePullAccount(t *testing.T) {
	for _, c := range []struct{ setUp, group bool }{{true, true}, {false, true}, {true, false}} {
		setUp, group := c.setUp, c.group
		e, ops := restoreEnv(t)
		var errb, outb bytes.Buffer
		e.Stderr, e.Stdout = &errb, &outb
		root := t.TempDir()
		repo, home := filepath.Join(root, "repo"), filepath.Join(root, "pull")
		file := filepath.Join(repo, "catalog-202612.jsonl")
		if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(repo, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if setUp {
			if err := os.WriteFile(filepath.Join(home, ".ssh", "authorized_keys"), []byte("restrict ...\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		asked := 0
		e.Backup.PullHome = home
		e.Backup.CreatePullAccount = func(context.Context) (int, error) {
			t.Error("a restore made or changed the pull account")
			return os.Getgid(), nil
		}
		e.Backup.PullGroup = func(context.Context) (int, error) {
			asked++
			if !group {
				return -1, errors.New("no such group")
			}
			return os.Getgid(), nil
		}
		be := &backup.Env{Paths: backup.Paths{Repo: repo}, Rec: &recCapture{}, Now: time.Now}
		cfg := restore.Config{Ops: ops, Repo: repo, Now: time.Now} // no restore.json: the run fails at once, and the repository is shared all the same
		finishRestore(context.Background(), e, cfg, restore.Plan{}, nil, be, time.Now(), "/mnt/repo")
		if want := map[bool]int{true: 1, false: 0}[setUp]; asked != want {
			t.Fatalf("set up %v: the group was asked for %d times", setUp, asked)
		}
		// Only Linux has groups and the setgid bit.
		if runtime.GOOS != "linux" {
			continue
		}
		if told := strings.Contains(errb.String(), "backup allow-pull"); told == group {
			t.Fatalf("group %v: standard error %q", group, errb.String())
		}
		dir, err := os.Stat(repo)
		if err != nil {
			t.Fatal(err)
		}
		f, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		shared := dir.Mode().Perm() == 0o750 && dir.Mode()&os.ModeSetgid != 0 && f.Mode().Perm() == 0o640
		if shared != (setUp && group) {
			t.Fatalf("set up %v, group %v: repository %v, catalog file %v", setUp, group, dir.Mode(), f.Mode())
		}
	}
}
