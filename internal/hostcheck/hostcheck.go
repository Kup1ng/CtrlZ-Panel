// Package hostcheck holds the first refusals of the panel host tool (p6-ops 9.3 step 1): not root, not Ubuntu 24.04, not
// amd64, systemd is not PID 1. `ctrlz-host keys` runs these four before it makes a key; `install` (O10) runs them first and
// then the rest of its list, so the four have one text and one exit code each, in this order.
//
// The facts are read once (Local) and judged as a value (Basic), so a test judges every host without being one.
package hostcheck

import (
	"fmt"
	"os"
	"runtime"
	"strings"
)

// Exit codes of the refusals. They are part of what an owner's script sees, so they do not change.
const (
	CodeNotRoot   = 20
	CodeNotUbuntu = 21
	CodeNotAMD64  = 22
	CodeNoSystemd = 23
)

// Refusal is a check that failed: the reason for the operator and the exit code of the command.
type Refusal struct {
	Code   int
	Reason string
}

func (r *Refusal) Error() string { return r.Reason }

// Facts is what the checks look at.
type Facts struct {
	Euid      int
	OSRelease string // the contents of /etc/os-release
	Arch      string // runtime.GOARCH
	PID1      string // /proc/1/comm
}

// Local reads the facts of this host.
func Local() Facts {
	f := Facts{Euid: os.Geteuid(), Arch: runtime.GOARCH}
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		f.OSRelease = string(b)
	}
	if b, err := os.ReadFile("/proc/1/comm"); err == nil {
		f.PID1 = strings.TrimSpace(string(b))
	}
	return f
}

// Basic runs the four checks in order and returns the first refusal, or nil.
func Basic(f Facts) *Refusal {
	if f.Euid != 0 {
		return &Refusal{CodeNotRoot, "this command runs as root: run it with sudo"}
	}
	id, version := osRelease(f.OSRelease)
	if id != "ubuntu" || version != "24.04" {
		return &Refusal{CodeNotUbuntu, fmt.Sprintf("the panel host is Ubuntu 24.04 only (this is %s %s)", printable(id), printable(version))}
	}
	if f.Arch != "amd64" {
		return &Refusal{CodeNotAMD64, fmt.Sprintf("the panel host is amd64 only (this is %s)", printable(f.Arch))}
	}
	if f.PID1 != "systemd" {
		return &Refusal{CodeNoSystemd, "systemd is not process 1 on this host"}
	}
	return nil
}

// osRelease returns ID and VERSION_ID of an os-release file. A value may be quoted; the last assignment of a key wins,
// as the shell that sources the file reads it.
func osRelease(text string) (id, version string) {
	for _, line := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		switch k {
		case "ID":
			id = v
		case "VERSION_ID":
			version = v
		}
	}
	return id, version
}

// printable keeps a value that came from a file short and safe to show.
func printable(s string) string {
	if s == "" {
		return "unknown"
	}
	out := make([]byte, 0, 24)
	for i := 0; i < len(s) && len(out) < 24; i++ {
		c := s[i]
		if c < 0x21 || c > 0x7e {
			c = '?'
		}
		out = append(out, c)
	}
	return string(out)
}
