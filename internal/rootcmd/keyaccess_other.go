//go:build !windows

package rootcmd

import "os"

// keyAccess is what the line about a new private key says of who can read it. trust.WriteNew asks for 0600, and a FAT or
// exFAT stick keeps no mode, so the file is looked at rather than assumed.
func keyAccess(path string) string {
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm()&0o077 != 0 {
		return "this file system keeps no mode: others can read it, so keep it where only you can"
	}
	return "mode 0600"
}
