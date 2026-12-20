package hostops

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// UpgradeStateFile is the record of a run of `ctrlz upgrade` or `ctrlz rollback` that survives a kill: /var/lib/ctrlz-ops/upgrade.json,
// root 0600 (p7-admin-ops 10.9 item 4). Every step reads it first and writes it after, so a run killed anywhere and started again with
// the same file continues from the step it had reached, and a run with another file is refused until the earlier one has ended.
const UpgradeStateFile = "upgrade.json"

// UpgradeState holds what a rerun needs and nothing a secret.
type UpgradeState struct {
	// Run is the id of the ops_runs row, which stays the same over reruns.
	Run string `json:"run"`
	// Kind is upgrade or rollback.
	Kind string `json:"kind"`
	// ArchiveSHA256 identifies the release file the run was started with (hex); a rollback has none.
	ArchiveSHA256 string `json:"archive_sha256,omitempty"`
	From          string `json:"from"`
	To            string `json:"to"`
	// Manifest is the manifest version of the release the run moves to; ManifestFrom the one it moves from.
	Manifest     uint64 `json:"manifest"`
	ManifestFrom uint64 `json:"manifest_from"`
	Code         int64  `json:"code"`
	Schema       int64  `json:"schema"`
	StartedAt    string `json:"started_at"`
	// SwitchedAt is when the link moved (RFC 3339 UTC); the restore line of a closed way back counts T from it.
	SwitchedAt string `json:"switched_at,omitempty"`
	// Steps maps a step to its word (pending, running, ok, failed).
	Steps     map[string]string `json:"steps"`
	NodesOnly bool              `json:"nodes_only,omitempty"`
	Skip      []string          `json:"skip,omitempty"`
	// StoppedNode and Error are what ended the run, as the closed words and ids of the record.
	StoppedNode string `json:"stopped_node,omitempty"`
	Error       string `json:"error,omitempty"`
	// Notes are the audit events already written, so the next run of the command writes only the rest.
	Notes []string `json:"notes,omitempty"`
	// RolledBack is set when the automatic rollback of a failed upgrade ended healthy; Rollback is "open" or a closing word.
	RolledBack bool   `json:"rolled_back,omitempty"`
	Rollback   string `json:"rollback,omitempty"`
	// RollbackTo is the release an open way back goes to; RestoreUntil is the T of the restore line printed when min_code closed it.
	RollbackTo   string `json:"rollback_to,omitempty"`
	RestoreUntil string `json:"restore_until,omitempty"`
	// Migrated says the new release's own migrate verb ended with 0 in step 5. An automatic rollback runs the failed release's migrate (an
	// Up that changes nothing, then CheckReach) only then: before it, that migrate would be the first run of the very step that failed, and
	// it would bring up the failed release's data services all over again (C3-R1-1).
	Migrated bool `json:"migrated,omitempty"`
	// MigrateStarted is written before the first verb that can change the database or its roles (bootstrap-repair, then migrate), so a run
	// that died or failed anywhere after it is known to have touched the schema even though Migrated never became true. The floor
	// fallback of a rollback and the skipped lead migrate are for a run that never got this far; for one that did, an unreadable floor is an
	// error and the link stays where it is (C3-SEC-R3-1).
	MigrateStarted bool `json:"migrate_started,omitempty"`
	// HubPin is the pin (hex SHA-256 of the hub leaf's public key, not a secret) the running hub of the release being left showed before step
	// 5 stopped it. Every node holds that pin, so step 6 compares the new hub's pin with it and not only with the file the new hub wrote
	// itself (C3-SEC-R3-4).
	HubPin string `json:"hub_pin,omitempty"`
	// RollingBack names the release a rollback of this run is putting back in use. It is written before the first change of the rollback,
	// so a kill in the middle is finished by the next `ctrlz upgrade FILE` or `ctrlz rollback` and never judged again from a link that
	// has already moved (C3-R1-8).
	RollingBack string `json:"rolling_back,omitempty"`
	// NoLeadMigrate is set on a rollback command that closes an open upgrade that had not migrated: the failed release's migrate is not run
	// first, and a rerun after a kill reads that choice from here. The negative is stored so that a file written before it existed keeps
	// the lead migrate (C3-SEC-R2-1).
	NoLeadMigrate bool `json:"no_lead_migrate,omitempty"`
	// Ended says the run is over, whatever its end; State is ok or failed then.
	Ended bool   `json:"ended,omitempty"`
	State string `json:"state,omitempty"`
}

// failCode is the exit code a failed run ended with.
func (st *UpgradeState) failCode() int {
	switch {
	case st.RolledBack:
		return UpgradeRolledBack
	case st.Rollback != "" && st.Rollback != "open":
		return UpgradeWayBackClosed
	}
	return UpgradeFailed
}

// touchedSchema says the run may have changed the database: its migration or the repair before it was started.
func (st *UpgradeState) touchedSchema() bool { return st.Migrated || st.MigrateStarted }

// UpgradeStateStore reads and writes upgrade.json under Dir (/var/lib/ctrlz-ops).
type UpgradeStateStore struct{ Dir string }

// Read returns the state, or nil when there is none. A file that does not decode is an error: a run must not start over one.
func (s UpgradeStateStore) Read() (*UpgradeState, error) {
	b, err := readCapped(filepath.Join(s.Dir, UpgradeStateFile), 64<<10)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var st UpgradeState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, errors.New("upgrade.json does not decode")
	}
	return &st, nil
}

// Write replaces the file by a temporary file and a rename, so a kill leaves the old state or the new one and never half of one.
func (s UpgradeStateStore) Write(st *UpgradeState) error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return WriteAtomic(s.Dir, UpgradeStateFile, append(b, '\n'), 0o600, nil)
}

// StepDone says a step ended ok.
func (st *UpgradeState) StepDone(step string) bool { return st.Steps[step] == "ok" }

// SetStep records the word of a step.
func (st *UpgradeState) SetStep(step, word string) {
	if st.Steps == nil {
		st.Steps = map[string]string{}
	}
	st.Steps[step] = word
}

// NoteWritten says an audit event was written already.
func (st *UpgradeState) NoteWritten(event string) bool {
	for _, e := range st.Notes {
		if e == event {
			return true
		}
	}
	return false
}

func (st *UpgradeState) started() time.Time {
	t, _ := time.Parse("2006-01-02T15:04:05Z", st.StartedAt)
	return t
}
