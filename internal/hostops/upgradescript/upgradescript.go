// Package upgradescript holds host-upgrade.sh, the docker calls of `ctrlz upgrade` and `ctrlz rollback`. The host tool embeds it and writes it
// before each use (p7-admin-ops 10.9 item 6), so the tool of one release drives the files of another.
package upgradescript

import (
	"embed"
	"io/fs"
)

//go:embed host-upgrade.sh
var scripts embed.FS

// Name is the file name the script is written under.
const Name = "host-upgrade.sh"

// ExitBeforeAnalytics is the code the verb migrate ends with when it ended before it started migrate-analytics: ClickHouse was not
// touched. Any other end that is not 0, a kill too, may have left a statistics view dropped and not made again.
const ExitBeforeAnalytics = 10

// SettleCut is the second argument of the verb settle that has it stop and remove the one-off containers of an earlier try in place of
// waiting for them: for a run that goes back, or ends.
const SettleCut = "cut"

// Text is the script. It is read from an embed.FS and not held in a package-level variable, which would be mutable state.
func Text() []byte {
	b, err := fs.ReadFile(scripts, Name)
	if err != nil {
		panic("upgradescript: the embedded script is missing: " + err.Error()) // the embed directive fails the build without the file
	}
	return b
}
