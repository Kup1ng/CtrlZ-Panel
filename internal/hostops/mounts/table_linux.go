package mounts

import "os"

// Table is the mount table of this process.
func Table() ([]byte, error) { return os.ReadFile("/proc/self/mountinfo") }
