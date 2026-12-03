//go:build !linux

package geoip

import (
	"os"
	"path/filepath"
)

// mapPath is the name of the file where there is no /proc. The panel runs on Linux only; this is
// for a developer's machine.
func mapPath(_ *os.File, dir, name string) string { return filepath.Join(dir, name) }
