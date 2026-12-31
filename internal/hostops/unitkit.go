package hostops

// What the two runs that live in a unit of their own share: `ctrlz adopt` (adoptunits.go) and `ctrlz upgrade` and `rollback`
// (upgradeunit.go). A file of a unit is written and its directory flushed, a program is called with a bound, and the state of a unit is
// read back.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// unitCallLimit ends a program that hangs: no call that manages a unit takes more than seconds on a healthy host.
const unitCallLimit = time.Minute

// unitKit is the helpers with their two seams of the kill tests: cut ends a step before it happens, replace stands for WriteAtomic.
type unitKit struct {
	run     Runner
	cut     func(step string) error
	replace func(dir, name string, data []byte, mode os.FileMode, check func(tmp string) error) error
}

func (k unitKit) at(step string) error {
	if k.cut != nil {
		return k.cut(step)
	}
	return nil
}

func (k unitKit) call(ctx context.Context, step, name string, args ...string) ([]byte, error) {
	return k.callWithin(ctx, unitCallLimit, step, name, args...)
}

// callWithin is call for the one program that may rightly take longer (a start that waits behind another unit).
func (k unitKit) callWithin(ctx context.Context, limit time.Duration, step, name string, args ...string) ([]byte, error) {
	if err := k.at(step); err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	return k.run.Run(cctx, name, args...)
}

// makeDir makes dir and flushes its parent: a directory made just now is as lost in a power cut as the files in it.
func (k unitKit) makeDir(step, dir string, mode os.FileMode) error {
	if err := k.at(step); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, mode); err != nil {
		return err
	}
	return flushDir(filepath.Dir(dir))
}

// writeFile replaces a file and flushes its directory, and says when the flush failed: a unit and the program it runs must be on the disk
// before something is changed on the strength of them. A file that holds data already is left as it is, because a new copy needs room and
// a way back runs on a full disk too.
func (k unitKit) writeFile(step, file string, data []byte, mode os.FileMode, check func(tmp string) error) error {
	if err := k.at(step); err != nil {
		return err
	}
	if !holds(file, data) {
		replace := k.replace
		if replace == nil {
			replace = WriteAtomic
		}
		if err := replace(filepath.Dir(file), filepath.Base(file), data, mode, check); err != nil {
			return fmt.Errorf("writing %s: %w", filepath.Base(file), err)
		}
	}
	return flushDir(filepath.Dir(file))
}

// removeFile removes a file that may be gone already, and flushes its directory.
func (k unitKit) removeFile(step, file string) error {
	if err := k.at(step); err != nil {
		return err
	}
	err := os.Remove(file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("removing %s: %w", filepath.Base(file), err)
	}
	return flushDir(filepath.Dir(file))
}

// flushWants flushes the links that `systemctl enable` made: they are what starts a unit after a power cut.
func (k unitKit) flushWants(systemdDir string) error {
	if err := k.at("flush the enabled units"); err != nil {
		return err
	}
	err := flushDir(filepath.Join(systemdDir, "multi-user.target.wants"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

func (k unitKit) activeState(ctx context.Context, unit string) (string, error) {
	out, err := k.call(ctx, "read "+unit, "systemctl", "show", unit, "--property=ActiveState")
	if err != nil {
		return "", fmt.Errorf("systemctl show %s failed: %w", unit, err)
	}
	s := unitProperties(out)["ActiveState"]
	if s == "" {
		return "", fmt.Errorf("hostops: systemd gave no state of %s", unit)
	}
	return s, nil
}

// holds says file is a plain file with exactly data in it.
func holds(file string, data []byte) bool {
	if fi, err := os.Lstat(file); err != nil || !fi.Mode().IsRegular() || fi.Size() != int64(len(data)) {
		return false
	}
	got, err := os.ReadFile(file)
	return err == nil && bytes.Equal(got, data)
}

// unitProperties reads the Name=value lines of `systemctl show`.
func unitProperties(out []byte) map[string]string {
	p := map[string]string{}
	for _, l := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			p[k] = v
		}
	}
	return p
}
