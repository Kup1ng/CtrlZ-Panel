package backup

import "embed"

// scripts holds the two shell files of this package. They are an embed.FS and not a []byte variable because a package-level variable
// is mutable state that a test or a caller could change (the repository's lint refuses it), while the files of an embed.FS cannot be.
//
//go:embed archive.sh pullgate.sh
var scripts embed.FS

// ArchiveScript is archive.sh, the archive_command of the postgres container. It lives here because the queue's rules (9.2) and the
// wal run that drains it are one contract; deploy/compose/postgres/archive.sh holds the same bytes, and TestArchiveScriptMatchesCompose
// fails when the two differ.
func ArchiveScript() []byte { return embeddedScript("archive.sh") }

// PullGateScript is the forced command of the pull account; AllowPull installs it.
func PullGateScript() []byte { return embeddedScript("pullgate.sh") }

func embeddedScript(name string) []byte {
	b, err := scripts.ReadFile(name)
	if err != nil {
		// The names are literals of this file and the embed directive above fails the build when one is missing.
		panic("backup: embedded " + name + ": " + err.Error())
	}
	return b
}
