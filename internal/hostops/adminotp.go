package hostops

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
)

// The one-time passwords of the host verbs of the admin console (p7-admin-ops 10.10.2). `sudo ctrlz admin reset-password` and
// `reset-totp` leave their password in a file of a directory of root's on /run (a tmpfs), and install step 7 leaves the first
// admin's in /etc/ctrlz. This file holds the check of that directory, the reap of one-off admin containers, the two sweeps and
// the counts of the doctor row, so `admin.go` of hostcli, install step 7 and `doctor.go` call one thing.
//
// Nothing here opens or reads a password file: the check is Lstat, the sweeps list and remove, and the counts read sizes and
// times (a source test of internal/lint holds this).

// AdminDropMaxAge is how long a password file stays before sweep (a) removes it. A one-time password is valid for 24 hours
// (AUTH 10.2), and an expired one counts as a wrong password; the extra hour is slack for a clock step.
const AdminDropMaxAge = 25 * time.Hour

// ErrDropAbsent is a drop directory that is not there: nothing to sweep.
var ErrDropAbsent = errors.New("the drop directory of one-time passwords is not there")

// DropError is a drop directory that was found and refused. Its text is closed: it names the reason and never a file.
type DropError struct{ Reason string }

func (e *DropError) Error() string {
	return "the drop directory of one-time passwords is not usable: " + e.Reason + " (something changed it; look before you run the command again)"
}

// AdminOTP is the places and the calls of one-time password files.
type AdminOTP struct {
	// Run is /run, where the script's run directories are made.
	Run string
	// Drop is /run/ctrlz/admin-otp, and its parent is /run/ctrlz.
	Drop string
	// Etc is /etc/ctrlz, where install step 7 leaves the first admin's file.
	Etc string
	// Compose runs the verb admin-reap.
	Compose Composer
	// Now gives the time of the age rules.
	Now func() time.Time
	// Owner gives a file's owner; the kernel's (ownerOf) by default. A test is not root and gives its own.
	Owner func(fi os.FileInfo) (uid, gid int, ok bool)
}

// AdminOTP is the one-time password places and calls of an install environment, with its owner seam (a test is not root).
func (e InstallEnv) AdminOTP() AdminOTP {
	a := AdminOTPOf(e.Paths, e.Compose, e.Now)
	a.Owner = e.AdminOwner
	return a
}

// AdminOTPOf takes the places from the paths of an install.
func AdminOTPOf(p InstallPaths, c Composer, now func() time.Time) AdminOTP {
	return AdminOTP{Run: p.Run, Drop: p.AdminOTP, Etc: p.Etc, Compose: c, Now: now}
}

// now is the application clock unless a test gave one: the age of a password file is judged against the stamp the disk holds.
func (a AdminOTP) now() time.Time { return appclock.Or(a.Now)() }

func (a AdminOTP) owner(fi os.FileInfo) (int, int, bool) {
	if a.Owner != nil {
		return a.Owner(fi)
	}
	return ownerOf(fi)
}

// checkDir judges one directory of the path to the drop: not a link, a directory, owned by root and with no mode bit that lets
// another user in (the drop itself: no group or other bit at all; its parent: not writable by group or other).
func (a AdminOTP) checkDir(path string, drop bool) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrDropAbsent
		}
		return &DropError{Reason: "it cannot be read"}
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return &DropError{Reason: "a link stands in its path"}
	}
	if !fi.IsDir() {
		return &DropError{Reason: "a file that is not a directory stands in its path"}
	}
	uid, _, ok := a.owner(fi)
	if !ok {
		return &DropError{Reason: "its owner cannot be read here"}
	}
	if uid != 0 {
		return &DropError{Reason: "a directory of its path is not owned by root"}
	}
	perm := fi.Mode().Perm()
	if drop && perm&0o077 != 0 {
		return &DropError{Reason: "it gives group or other a mode bit"}
	}
	if !drop && perm&0o022 != 0 {
		return &DropError{Reason: "/run/ctrlz is writable by group or other"}
	}
	return nil
}

// Prepare checks the drop directory and its parent. With create it first makes them (0700), which only a reset does; without it a
// directory that is not there is ErrDropAbsent, and the sweep has nothing to do. It never repairs a mode: something changed it, and
// the operator must look. Every check is Lstat, so a link is found and never followed.
func (a AdminOTP) Prepare(create bool) error {
	if a.Drop == "" {
		return &DropError{Reason: "no path is configured"}
	}
	parent := filepath.Dir(a.Drop)
	if create {
		// The parent is judged before anything is made below it: MkdirAll follows a link in the path, so a link at /run/ctrlz would
		// otherwise receive the drop.
		if err := a.checkDir(parent, false); errors.Is(err, ErrDropAbsent) {
			if err := os.MkdirAll(parent, 0o700); err != nil {
				return &DropError{Reason: "it cannot be made"}
			}
		} else if err != nil {
			return err
		}
		if err := os.MkdirAll(a.Drop, 0o700); err != nil {
			return &DropError{Reason: "it cannot be made"}
		}
	}
	if err := a.checkDir(parent, false); err != nil {
		return err
	}
	return a.checkDir(a.Drop, true)
}

// Reap removes the one-off admin containers an earlier run left (the script verb admin-reap). Its error is the verb's.
func (a AdminOTP) Reap(ctx context.Context) error {
	_, err := a.Compose.Do(ctx, "admin-reap")
	return err
}

// SweepDrop is sweep (a): it removes the regular files of the drop that are older than AdminDropMaxAge. It opens the directory as a
// root (os.OpenRoot), so no entry is followed out of it; a link or any other kind of entry stays, for the doctor row to count. The
// caller has run Prepare.
func (a AdminOTP) SweepDrop() (removed int, err error) {
	var root dropRoot
	root, err = os.OpenRoot(a.Drop)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	dir, err := root.Open(".")
	if err != nil {
		return 0, err
	}
	entries, err := dir.ReadDir(-1)
	dir.Close()
	if err != nil {
		return 0, err
	}
	now := a.now()
	var first error
	for _, e := range entries {
		fi, err := root.Lstat(e.Name())
		if err != nil {
			first = errors.Join(first, err)
			continue
		}
		if !fi.Mode().IsRegular() || now.Sub(fi.ModTime()) <= AdminDropMaxAge {
			continue
		}
		if err := root.Remove(e.Name()); err != nil {
			first = errors.Join(first, err)
			continue
		}
		removed++
	}
	return removed, first
}

// IsRunDirName reports whether a directory of /run is one that the sweep removes and the doctor row counts: the script's private run
// directories, ctrlz-otp.* (admin-otp) and ctrlz-bootstrap.* (the old verb). It is exported for the test of the text that sends an
// operator to make such a directory by hand.
func IsRunDirName(name string) bool {
	return strings.HasPrefix(name, "ctrlz-otp.") || strings.HasPrefix(name, "ctrlz-bootstrap.")
}

// SweepRun is sweep (b): it removes every run directory of the script in /run, whatever its age. The caller holds the host lock and
// has just reaped every one-off admin container, so none belongs to a running command. A link stays, and os.RemoveAll does not
// follow a link inside a directory.
func (a AdminOTP) SweepRun() (removed int, err error) {
	if a.Run == "" {
		return 0, nil
	}
	entries, err := os.ReadDir(a.Run)
	if err != nil {
		return 0, err
	}
	var first error
	for _, e := range entries {
		if !IsRunDirName(e.Name()) {
			continue
		}
		path := filepath.Join(a.Run, e.Name())
		fi, err := os.Lstat(path)
		if err != nil || !fi.IsDir() {
			continue
		}
		if err := os.RemoveAll(path); err != nil {
			first = errors.Join(first, err)
			continue
		}
		removed++
	}
	return removed, first
}

// Clean is the reap and then both sweeps, run at the start of every `ctrlz admin` command and of install step 7, under the host lock.
// None of it changes an exit code: a failure is one fixed warning line. When the reap failed (any code, the 2 of an older script
// among them), sweep (b) is skipped, because a container may still be writing into a run directory; sweep (a) still runs, since the
// drop is a directory no container mounts. Sweep (a) runs only after its own check passes, and not when the directory is absent.
func (a AdminOTP) Clean(ctx context.Context, warn func(string)) {
	reapErr := a.Reap(ctx)
	if reapErr != nil {
		warn("the one-off admin containers an earlier run may have left could not be removed; the run directories in /run are left until the next command")
	}
	switch err := a.Prepare(false); {
	case err == nil:
		if _, err := a.SweepDrop(); err != nil {
			warn("expired one-time password files in the drop directory could not all be removed")
		}
	case errors.Is(err, ErrDropAbsent):
	default:
		warn(err.Error() + "; its old files were not swept")
	}
	if reapErr == nil {
		if _, err := a.SweepRun(); err != nil {
			warn("run directories left in /run could not all be removed")
		}
	}
}

// Detail is the text of the doctor row and of the `status` line: counts and ages, never a file name that a run made, and nothing a
// file holds. A host with none of these says so. Nothing is removed.
func (a AdminOTP) Detail() string {
	now := a.now()
	var parts []string
	if a.Drop != "" {
		if fi, err := os.Lstat(a.Drop); err == nil && fi.IsDir() {
			if es, err := os.ReadDir(a.Drop); err == nil && len(es) > 0 {
				oldest := time.Duration(0)
				for _, e := range es {
					if info, err := e.Info(); err == nil && now.Sub(info.ModTime()) > oldest {
						oldest = now.Sub(info.ModTime())
					}
				}
				parts = append(parts, fmt.Sprintf("%d %s in %s, the oldest %s", len(es), plural(len(es), "file", "files"), a.Drop, hours(oldest)))
			}
		} else if err == nil {
			parts = append(parts, a.Drop+" is not a plain directory")
		}
	}
	if a.Run != "" {
		n := 0
		if es, err := os.ReadDir(a.Run); err == nil {
			for _, e := range es {
				if fi, err := os.Lstat(filepath.Join(a.Run, e.Name())); IsRunDirName(e.Name()) && err == nil && fi.IsDir() {
					n++
				}
			}
		}
		if n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s left in %s", n, plural(n, "run directory", "run directories"), a.Run))
		}
	}
	// The first admin's file, and the two that a killed install step 7 leaves (O10-r3-1, O10-r4-1). Each is root 0600 on a disk that
	// survives a reboot, so each is counted: a valid password for the only admin must not wait there unseen (AV3-3).
	if a.Etc != "" {
		for _, name := range []string{"bootstrap-password", "bootstrap-password.new", "bootstrap-password.interrupted"} {
			p := filepath.Join(a.Etc, name)
			if fi, err := os.Lstat(p); err == nil {
				parts = append(parts, fmt.Sprintf("%s present, %s old", p, hours(now.Sub(fi.ModTime()))))
			}
		}
	}
	if len(parts) == 0 {
		return "no one-time password files"
	}
	return strings.Join(parts, "; ")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// hours writes an age in whole hours, "under 1 h" below the first.
func hours(d time.Duration) string {
	if d < time.Hour {
		return "under 1 h"
	}
	return fmt.Sprintf("%d h", int(d/time.Hour))
}

// CleanRun is the first thing of install step 7: it reaps one-off admin containers an earlier run left and then sweeps the run
// directories of the script (reap and sweep (b), p7-admin-ops 10.10.2 Leftovers). It changes no outcome: a failure is one line.
func (a AdminOTP) CleanRun(ctx context.Context, warn func(string)) {
	if err := a.Reap(ctx); err != nil {
		warn("the one-off admin containers an earlier run may have left could not be removed; the run directories in /run are left until the next command")
		return
	}
	if _, err := a.SweepRun(); err != nil {
		warn("run directories left in /run could not all be removed")
	}
}
