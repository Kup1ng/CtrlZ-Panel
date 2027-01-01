package trust

import (
	"encoding/json"
	"errors"
)

// UpdateVersions is a read, change and rewrite of versions.json (p7-admin-ops 10.9 item 10): `ctrlz upgrade`, `ctrlz rollback` and
// `ctrlz os upgrade` change one field and leave the others as they are. The write is a temporary file, an fsync and a rename in the same
// directory, in the mode FirstInstall writes (0644), so a stop leaves the old file or the new one and never half of either.
//
// change sees the current values (the zero value when the file is missing) and may set any field; it must not be nil. Neither this
// function nor the caller holds a lock: the host tool holds the host lock for the whole command, which is what keeps two writers apart.
func UpdateVersions(dir string, change func(*Versions)) error {
	if change == nil {
		return errors.New("trust: UpdateVersions needs a change")
	}
	v, err := ReadVersions(dir)
	if err != nil {
		return err
	}
	change(&v)
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(dir, VersionsFile, append(b, '\n'), 0o644)
}
