// Package adoptscript holds host-adopt.sh, the docker, ss and chronyc reads of `ctrlz adopt` (p7-panel-convert 11). The host tool embeds it
// and hands its text to `sh -c`, so a read leaves no file behind.
package adoptscript

import (
	"embed"
	"io/fs"
)

//go:embed host-adopt.sh
var scripts embed.FS

// Name is the file of the script and the name it runs under.
const Name = "host-adopt.sh"

// Text is the script. It is read from an embed.FS and not held in a package-level variable, which would be mutable state.
func Text() []byte {
	b, err := fs.ReadFile(scripts, Name)
	if err != nil {
		panic("adoptscript: the embedded script is missing: " + err.Error()) // the embed directive fails the build without the file
	}
	return b
}
