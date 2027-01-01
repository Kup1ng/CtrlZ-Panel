package main

import (
	"fmt"
	"io"

	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
)

// cmdSet is the release set (p6-ops 9.1). `set plan` prints what scripts/release-set.sh builds and copies, because this
// program starts no process; `set seal` holds the directory the script filled to the same list and writes the SHA-256
// file of each program.
func cmdSet(args []string, out io.Writer) error {
	usage := fmt.Errorf("usage: set plan | set seal --dir DIR")
	if len(args) == 0 {
		return usage
	}
	switch args[0] {
	case "plan":
		if len(args) != 1 {
			return usage
		}
		for _, b := range release.SetBuilds() {
			fmt.Fprintf(out, "build %s %s %s %s\n", b.GOOS, b.GOARCH, b.Package, b.Name)
		}
		for _, c := range release.SetCopies() {
			fmt.Fprintf(out, "copy %s %s\n", c.From, c.Name)
		}
		return nil
	case "seal":
		fs := flags("set seal")
		dir := fs.String("dir", "", "")
		if err := fs.Parse(args[1:]); err != nil || *dir == "" || fs.NArg() != 0 {
			return usage
		}
		if err := release.SealSet(*dir); err != nil {
			return err
		}
		for _, n := range release.SetFiles() {
			fmt.Fprintln(out, n)
		}
		return nil
	}
	return usage
}
