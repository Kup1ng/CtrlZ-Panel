package hostops

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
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
	// SwitchedAt is when the link moved (RFC 3339 UTC); the restore line of a closed way back counts T from it. In a rollback run it is the
	// time the release it left (From) was put in use: the restore line of that rollback counts from the change that release made.
	SwitchedAt string `json:"switched_at,omitempty"`
	// FromSince (an upgrade run) and ToSince (a rollback run) are the time the release on the other side was put in use, as far as the
	// chain of runs says: the restore line of a later rollback counts T from the time the release it leaves went in use, not from the time of
	// the run that last touched upgrade.json (C3-W22R3-5). Empty when it is not known.
	FromSince string `json:"from_since,omitempty"`
	ToSince   string `json:"to_since,omitempty"`
	// Steps maps a step to its word (pending, running, ok, failed).
	Steps     map[string]string `json:"steps"`
	NodesOnly bool              `json:"nodes_only,omitempty"`
	Skip      []string          `json:"skip,omitempty"`
	// NoWitness are the nodes of --no-witness (10.12.1).
	NoWitness []string `json:"no_witness,omitempty"`
	// InStep is the row of the node whose step was begun and has not ended well. A run taken up after a kill judges the step against it, and
	// the next run asks before it moves past a node that step would not have taken.
	InStep *StepMark `json:"in_step,omitempty"`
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
	// AnalyticsStarted says the ClickHouse half of the migrate may have begun. It is written before the verb `migrate`, which runs that half
	// after the PostgreSQL one, and taken back when the verb ends with the code that says it never got there; a run killed inside the verb
	// keeps it, since nobody can say how far it was. MigrateStarted alone does not say it: a failed bootstrap repair or PostgreSQL migrate
	// leaves ClickHouse as it was (J46-host3-1).
	AnalyticsStarted bool `json:"analytics_started,omitempty"`
	// AnalyticsFinished says a rollback ran the ClickHouse migrations of the release whose migrate was cut to their end, so no view of
	// theirs is missing although Migrated never became true (J46-host2-1).
	AnalyticsFinished bool `json:"analytics_finished,omitempty"`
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
	// EndSent says the row of the end of the run was sent and answered (a row the recorder had to spool is sent again with the next command, which is harmless: the same id is an upsert). The end is written here before it is sent, so a
	// kill between the two leaves an ended run whose row still says running; the next command resends the row, the same id being an upsert
	// (C3-W22R2-3).
	EndSent bool `json:"end_sent,omitempty"`
	// NodeMarked says this run raised the node mark of versions.json from NodeMarkFrom to the version of the release; NodeAsked says a node
	// answered ok to a raise of this run. A raise that no node accepted takes the mark back, so a refusal at the first node does not close
	// the way back for good (C3-SEC-W22R2-2).
	NodeMarked   bool   `json:"node_marked,omitempty"`
	NodeMarkFrom uint64 `json:"node_mark_from,omitempty"`
	NodeAsked    bool   `json:"node_asked,omitempty"`
	// RaisedBefore says an earlier run that ended without success had raised a node. This run finds that node at the version and asks
	// nothing of it, and nothing has looked at its new bundle since, so the closing line is still owed. Not part of NodeAsked, which is
	// about this run's own node mark.
	RaisedBefore bool `json:"raised_before,omitempty"`
	// The fields below are what the unit of the run needs (10.11). StartedByUnit says the run is one the unit takes up; a run in a terminal
	// (no systemd to take it) has it false. Tries counts the tries of the unit in one direction, forward or back, since a person last typed
	// the command; it is written before a try does anything, so a try that is killed has counted. BootID is the boot the last try ran in: a
	// run taken up under another one may find the new release started by ctrlz-panel.service.
	StartedByUnit bool   `json:"started_by_unit,omitempty"`
	Tries         int    `json:"tries,omitempty"`
	BootID        string `json:"boot_id,omitempty"`
	// StackDown is set before the apps are stopped and cleared when they are up again, so that a run that ends in between knows the panel
	// may be down (10.11.4).
	StackDown bool `json:"stack_down,omitempty"`
	// StepAt is when the step or the rollback that is under way began, for the status line.
	StepAt string `json:"step_at,omitempty"`
	// BackupAt is when the runs of the backup step began, the last time they were made. A later process of the run judges from it whether
	// that backup is still the way back of a panel that moves now.
	BackupAt string `json:"backup_at,omitempty"`
	// Unverified names the release the run leaves whose files a later try found not to match its manifest: nothing of its directory is
	// run or started by the tool (10.11.4).
	Unverified string `json:"unverified,omitempty"`
	// EndTries counts the tries of the unit to send the record of a run that has ended (10.11.3).
	EndTries int `json:"end_tries,omitempty"`
	// Exit is the exit code a run ended with, for the command that shows a run it did not run itself. A file of a tool that did not write
	// it leaves failCode to say.
	Exit int `json:"exit,omitempty"`
	// Closed is the open upgrade that a typed rollback closed, while its row or an audit note is still to be sent. It travels in the state of
	// the rollback so that closing the one and opening the other is a single write: a command that dies before that write leaves the upgrade
	// open, and the unit takes it up (10.11.2).
	Closed *UpgradeState `json:"closed,omitempty"`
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

// exitCode is the exit of an ended run as the command that runs it in its own process gives it.
func (st *UpgradeState) exitCode() int {
	switch {
	case st.State == "ok" && pendingNotes(st):
		return UpgradeNotesPending
	case st.State == "ok":
		return UpgradeOK
	case st.Exit != 0:
		return st.Exit
	}
	return st.failCode()
}

// failedStep is the step that was judged failed, or empty. An open run that has one was cut between the judgement and its end.
func (st *UpgradeState) failedStep() string {
	for _, s := range opsrec.UpgradeSteps() {
		if st.Steps[s] == opsrec.StepFailed {
			return s
		}
	}
	return ""
}

// goingBack says the tries of the run are tries of its way back: a rollback was asked for or is marked, or a step was judged failed and
// the run was cut before it ended.
func (st *UpgradeState) goingBack() bool {
	return st.Kind == string(opsrec.KindRollback) || st.RollingBack != "" || st.failedStep() != ""
}

// tested says only housekeeping is left of a run that goes forward: the release passed its health check, or the nodes of a nodes-only run
// have taken theirs.
func (st *UpgradeState) tested() bool {
	if st.NodesOnly {
		return st.StepDone(opsrec.StepBackup) && st.StepDone(opsrec.StepNodes)
	}
	return st.StepDone(opsrec.StepHealth)
}

// clearVerdict takes back the judgement of a run that was cut before it ended, so that the step runs again. The step stays one that has
// begun: a way back looks at that.
func (st *UpgradeState) clearVerdict() {
	if s := st.failedStep(); s != "" && st.RollingBack == "" {
		st.SetStep(s, opsrec.StepRunning)
		st.Error, st.StoppedNode = "", ""
	}
}

// putInUseAt is the time the named release went in use, as this run says it: the switch of an upgrade that moved to it, the since-time a
// rollback carried for the release it moved to, or the time of the release a rollback left when that rollback did not move the link
// (it closed after its leading migrate, exit 8). Empty when this run does not say. Safe on nil.
func (st *UpgradeState) putInUseAt(rel string) string {
	switch {
	case st == nil:
		return ""
	case st.To == rel && st.Kind == "rollback":
		return st.ToSince
	case st.To == rel:
		return st.SwitchedAt
	case st.From == rel && st.Kind == "rollback" && st.Ended && st.State == "failed":
		return st.SwitchedAt
	}
	return ""
}

// sinceOfPrevious is the time prev went in use when the upgrade that put cur in use came from it, as that upgrade recorded it.
func (st *UpgradeState) sinceOfPrevious(cur, prev string) string {
	if st != nil && st.Kind == "upgrade" && st.To == cur && st.From == prev {
		return st.FromSince
	}
	return ""
}

// migrateCut says the ClickHouse half of the migrate may have begun and did not end, so a view may be dropped and not made again, and no
// rollback has finished it since. A rollback command carries this mark of the upgrade it undoes.
func (st *UpgradeState) migrateCut() bool {
	return st.AnalyticsStarted && !st.Migrated && !st.AnalyticsFinished
}

// CutMigration is the release whose ClickHouse migrations the run says may have begun, did not end and were not finished by a rollback:
// the target of an upgrade, or the release a rollback left. Empty when there is none. Safe on nil.
func (st *UpgradeState) CutMigration() string {
	switch {
	case st == nil || !st.migrateCut():
		return ""
	case st.Kind == "rollback":
		return st.From
	}
	return st.To
}

// runsLeftFiles says a way back would run a file of the release being left: its leading migrate, or the retry of its ClickHouse
// migration. An upgrade leads with that migrate when its own ended; a typed rollback unless the command said otherwise.
func (st *UpgradeState) runsLeftFiles() bool {
	lead := st.Migrated || st.Kind == string(opsrec.KindRollback)
	return lead && !st.NoLeadMigrate || st.migrateCut()
}

// touchedSchema says the run may have changed the database: its migration or the repair before it was started.
func (st *UpgradeState) touchedSchema() bool { return st.Migrated || st.MigrateStarted }

// raisedANode says this run, or an ended and failed one before it, put a node on a new bundle.
func (st *UpgradeState) raisedANode() bool { return st.NodeAsked || st.RaisedBefore }

// leftRaised is what the run after st takes over as RaisedBefore. A run that ended ok has said its closing line itself. Nil is no run.
func (st *UpgradeState) leftRaised() bool {
	return st != nil && st.Ended && st.State != "ok" && st.raisedANode()
}

// StepMark is what a node's row said just before its raise (hostops raiseBase).
type StepMark struct {
	Node       string `json:"node"`
	Version    uint64 `json:"version"`
	Quarantine int    `json:"quarantine,omitempty"`
	Resolved   bool   `json:"resolved,omitempty"`
	// Mute says its dns was telling nothing then, so it is not asked to afterwards (raiseBase.mute).
	Mute      bool `json:"mute,omitempty"`
	Withdrawn bool `json:"withdrawn,omitempty"`
}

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
