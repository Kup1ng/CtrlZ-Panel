// Package mounts answers whether a directory can be set aside by a rename. Linux refuses to rename a mount point (EBUSY), whatever is mounted
// there, so a command that does that (`backup init --new`, `backup pull --accept chain`) has to know before it writes anything.
package mounts

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

// Point returns a mount point that is dir or lies below it, or "" when there is none. read gives the text of the kernel's mount table; nil reads
// the one of this process. A comparison of device numbers is not enough: a bind mount of a directory of the same disk has the device of its
// parent and cannot be renamed either.
func Point(read func() ([]byte, error), dir string) (string, error) {
	if read == nil {
		read = Table
	}
	table, err := read()
	if err != nil {
		return "", fmt.Errorf("the mount table does not read: %w", err)
	}
	// The table names real paths, so a link above dir is followed first. A directory that does not resolve is compared as it is given.
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	// The table is written with slashes; a test on another system gives its own paths.
	return within(table, filepath.ToSlash(filepath.Clean(dir))), nil
}

// within reads the lines of /proc/self/mountinfo, where the fifth field is the mount point.
func within(table []byte, dir string) string {
	for _, line := range strings.Split(string(table), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		if p := filepath.ToSlash(unescape(f[4])); p == dir || strings.HasPrefix(p, dir+"/") {
			return p
		}
	}
	return ""
}

// unescape undoes the octal escapes of the table: a space, a tab, a newline and a backslash in a path are written as \040 and so on.
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
