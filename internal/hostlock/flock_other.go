//go:build !linux

package hostlock

import (
	"errors"
	"os"
)

var errBusy = errors.New("busy")

func openLockFile(string) (*os.File, error) { return nil, ErrUnsupported }

func tryLock(*os.File) error { return ErrUnsupported }
