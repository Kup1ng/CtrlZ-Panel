package backup

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
)

// ErrNoPullAccount is what PullGroup answers on a server that has no account ctrlz-pull, or no group of it.
var ErrNoPullAccount = errors.New("backup: this server has no account ctrlz-pull")

// noPullAccount is the exit code by which pull-gid says so.
const noPullAccount = 3

// PullAccount makes the system account ctrlz-pull of 9.5 and its home, or sets an existing one right, and returns the id of its group.
// It is the verb pull-account of host-backup.sh: useradd is not on the closed list of programs of the host tool, and the release's
// scripts are where such commands are kept. An empty script is the one of the current release.
func PullAccount(ctx context.Context, run hostops.Runner, script string) (int, error) {
	return groupVerb(ctx, run, script, "pull-account")
}

// PullGroup returns the id of that group and changes nothing (the verb pull-gid). It is what a restore and `backup init` use: pull-account
// sets an existing account right, which gives the shell and the login back to one the operator had disabled, say after the off-site machine
// was stolen (BACKUPFIX-S4-1). Only `backup allow-pull`, the command typed for the account, may do that; `backup init` makes the account
// only where PullGroup answers ErrNoPullAccount.
func PullGroup(ctx context.Context, run hostops.Runner, script string) (int, error) {
	return groupVerb(ctx, run, script, "pull-gid")
}

// groupVerb runs a verb of host-backup.sh that prints a group id.
func groupVerb(ctx context.Context, run hostops.Runner, script, verb string) (int, error) {
	out, err := run.Run(ctx, "sh", ScriptPG{Script: script}.script(), verb)
	if err != nil {
		if verb == "pull-gid" && hostops.ExitCode(err) == noPullAccount {
			return -1, ErrNoPullAccount
		}
		return -1, fmt.Errorf("backup: %s failed (%d)", verb, hostops.ExitCode(err))
	}
	gid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	// Group 0 would hand the repository to root's group and tell the owner the account has it.
	if err != nil || gid <= 0 {
		return -1, fmt.Errorf("backup: %s printed no group id", verb)
	}
	return gid, nil
}

// ShareRepo lets the pull account's group read the repository (9.4: root, group ctrlz-pull, files 0640), and nobody else. The
// directories are setgid, so what a later run writes takes the group. `backup init` runs it, and `backup allow-pull` runs it again,
// which is what repairs a repository made before the account was, or filled by a restore on a new server; a restore runs it where the
// off-site copy was set up. A repository that does
// not exist yet is left for `backup init`.
func ShareRepo(repo string, gid int) error {
	if _, err := os.Stat(repo); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	// The account has to pass the directory above to reach the repository, and MkdirAll made that one with the repository's own mode,
	// root's alone. Search permission only: the account cannot list it.
	parent := filepath.Dir(repo)
	st, err := os.Stat(parent)
	if err != nil {
		return err
	}
	if err := os.Chmod(parent, st.Mode().Perm()|0o011|st.Mode()&os.ModeSetgid); err != nil {
		return err
	}
	return filepath.WalkDir(repo, func(p string, d fs.DirEntry, err error) error {
		// A temporary object that a running backup renamed away between the listing and the look.
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		var mode os.FileMode
		switch {
		case d.IsDir():
			mode = 0o750 | os.ModeSetgid
		case d.Type().IsRegular():
			mode = 0o640
		default:
			return nil // a link is never followed
		}
		// The group first: a chown may clear the setgid bit that the chmod then sets.
		if err := errors.Join(os.Chown(p, -1, gid), os.Chmod(p, mode)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	})
}
