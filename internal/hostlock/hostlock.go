// Package hostlock is the one lock of the panel host's tool (p6-ops 9.7, P7 9.1): /run/ctrlz-host.lock, an
// exclusive flock with the holder's command written in the file. `keys`, `install`, `bundle import`, `root install`,
// `os upgrade` and scripts/domain-apply.sh take it, so two of them never change the trust directory, the secrets or
// the services at once. The scripts use flock(1) on the same file; this package is the same lock from Go.
//
// A typed command waits ten seconds and then ends naming the holder, so an operator knows what to wait for; the
// timer that renews certificates waits two hours, because the ClickHouse backup holds the lock at 04:30. Commands that
// only read take none. P7's `ctrlz upgrade`, restore and backup use this package.
package hostlock

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

const (
	// DefaultPath is the lock file of the host tool.
	DefaultPath = "/run/ctrlz-host.lock"
	// DefaultRestorePath is where P7 9.6 records a restore. A file without finished_at is a restore that is open, or one that
	// crashed.
	DefaultRestorePath = "/var/lib/ctrlz-ops/restore.json"

	// TypedWait is how long a command an operator typed waits for the lock.
	TypedWait = 10 * time.Second
	// TimerWait is how long the certificate timer's run waits, and then fails.
	TimerWait = 2 * time.Hour

	// pollEvery is the spacing of the tries. A blocking flock cannot be cancelled by a context, so the wait is a loop of
	// non-blocking tries.
	pollEvery = 100 * time.Millisecond

	maxHolder      = 64
	maxRestoreFile = 1 << 20
)

// ErrRestoreOpen is the code a typed command ends with while a restore is open (p6-ops 9.7).
var ErrRestoreOpen = errors.New("restore_open")

// ErrUnsupported is returned where the host tool cannot run: only Linux has the lock.
var ErrUnsupported = errors.New("hostlock: the host lock needs Linux")

// HeldError says another command holds the lock, and which one.
type HeldError struct{ Holder string }

func (e *HeldError) Error() string {
	if e.Holder == "" {
		return "hostlock: another host command holds the lock"
	}
	return fmt.Sprintf("hostlock: another host command holds the lock: %s", e.Holder)
}

// Lock is a held lock. Release it when the command is done; the process ending releases it too, which is what makes a
// crashed command leave no stale lock behind.
type Lock struct{ f *os.File }

// Acquire takes the lock for command, waiting at most wait (0 tries once). It ends with a *HeldError when the time is
// up, and with the context's error when the context ends first.
func Acquire(ctx context.Context, path, command string, wait time.Duration) (*Lock, error) {
	f, err := openLockFile(path)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	tick := time.NewTicker(pollEvery)
	defer tick.Stop()
	for {
		switch err := tryLock(f); {
		case err == nil:
			if err := writeHolder(f, command); err != nil {
				_ = f.Close()
				return nil, err
			}
			return &Lock{f: f}, nil
		case !errors.Is(err, errBusy):
			_ = f.Close()
			return nil, err
		}
		select {
		case <-ctx.Done():
			holder := readHolder(f)
			_ = f.Close()
			if cerr := context.Cause(ctx); errors.Is(cerr, context.Canceled) {
				return nil, cerr
			}
			return nil, &HeldError{Holder: holder}
		case <-tick.C:
		}
	}
}

// Release gives the lock up. The holder's name goes first: a lock nobody holds must not name a command.
func (l *Lock) Release() error {
	if l == nil || l.f == nil {
		return nil
	}
	_ = l.f.Truncate(0)
	err := l.f.Close()
	l.f = nil
	return err
}

// writeHolder puts the command name in the file the lock is on. The name is shown to the next operator who waits, so it is
// cut to printable ASCII (a command line may carry anything) and to a short length.
func writeHolder(f *os.File, command string) error {
	if err := f.Truncate(0); err != nil {
		return err
	}
	_, err := f.WriteAt([]byte(Sanitize(command)+"\n"), 0)
	return err
}

func readHolder(f *os.File) string {
	buf := make([]byte, 4*maxHolder)
	n, _ := f.ReadAt(buf, 0)
	return Sanitize(string(buf[:n]))
}

// Sanitize keeps printable ASCII, turns any other byte into '?', trims the line end and cuts to 64 bytes.
func Sanitize(s string) string {
	out := make([]byte, 0, maxHolder)
	for i := 0; i < len(s) && len(out) < maxHolder; i++ {
		c := s[i]
		if c == '\n' || c == '\r' {
			break
		}
		if c < 0x20 || c > 0x7e {
			c = '?'
		}
		out = append(out, c)
	}
	return string(out)
}

// RestoreOpen reports whether a restore is open: restore.json exists and has no finished_at (p6-ops 9.7). A file that is
// there and cannot be read or parsed counts as open: a restore that crashed half-way may have left a half file, and
// starting services on a half-restored database is what the check is for.
func RestoreOpen(path string) (bool, error) {
	b, err := readFileCapped(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return true, err
	}
	var doc struct {
		FinishedAt any `json:"finished_at"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return true, nil
	}
	switch v := doc.FinishedAt.(type) {
	case nil:
		return true, nil
	case string:
		return strings.TrimSpace(v) == "", nil
	default:
		// false, 0 or an object is a placeholder a restore left, not a time: fail closed like every other doubt.
		return true, nil
	}
}

// CheckRestore returns ErrRestoreOpen while a restore is open. A command that starts services calls it after it holds the lock.
func CheckRestore(path string) error {
	open, err := RestoreOpen(path)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrRestoreOpen, err)
	}
	if open {
		return ErrRestoreOpen
	}
	return nil
}

func readFileCapped(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxRestoreFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxRestoreFile {
		return nil, errors.New("hostlock: restore.json over its limit")
	}
	return b, nil
}
