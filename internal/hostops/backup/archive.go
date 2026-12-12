package backup

import _ "embed"

// ArchiveScript is archive.sh, the archive_command of the postgres container. It lives here because the queue's rules (9.2) and the
// wal run that drains it are one contract; package B0 puts the same bytes at deploy/compose/postgres/archive.sh, and
// TestArchiveScriptMatchesCompose fails when the two differ.
//
//go:embed archive.sh
var ArchiveScript []byte
