package opsrec

import (
	"fmt"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
)

// UpgradeDetail is the detail of an ops_runs row of kind upgrade or rollback (p7-admin-ops 10.9 item 7). It is flat and closed, since
// Decode refuses anything else: the host tool writes it, the worker's watch and the /upgrade page read it, and every word here is one the
// host chose, never the text of an error or of a program's answer.
type UpgradeDetail struct {
	// Class is panel or os. A failed os run alerts too, and a later good panel run does not close it.
	Class string
	// From and To are release names (os runs have neither); ManifestVersion is the manifest version of the release in use after the run.
	From, To        string
	ManifestVersion int64
	// Code is the release's own code number, Schema the migration number the database stands at, MinCode the floor of schema_compat.
	Code, Schema, MinCode int64
	// Steps holds one word per step: pending, running, ok or failed.
	Steps map[string]string
	// StoppedNode is the id of the node a rolling upgrade stopped at.
	StoppedNode string
	// Error is a closed word (UpgradeErrors), empty on success.
	Error string
	// Releases are the release names on disk, oldest first.
	Releases []string
	// Rollback is "open" or the word that closes the way back (RollbackClosed); RollbackTo is the release a rollback would go to.
	Rollback, RollbackTo string
	// RestoreUntil is the time T of the restore line printed when the way back is closed by min_code.
	RestoreUntil string
	RolledBack   bool
	NodesOnly    bool
	// RebootRequired is set by an os run whose script asked for it; Install marks the run that `install` records at its end.
	RebootRequired bool
	Install        bool
}

// The steps of an upgrade, in order. A step name is a key of the detail (step_<name>).
const (
	StepPreflight = "preflight"
	StepBackup    = "backup"
	StepNodes     = "nodes"
	StepHost      = "host"
	StepStack     = "stack"
	StepHealth    = "health"
	StepFinish    = "finish"
)

// UpgradeSteps lists the steps in the order they run.
func UpgradeSteps() []string {
	return []string{StepPreflight, StepBackup, StepNodes, StepHost, StepStack, StepHealth, StepFinish}
}

// The words of a step.
const (
	StepPending = "pending"
	StepRunning = "running"
	StepOK      = "ok"
	StepFailed  = "failed"
)

// UpgradeErrors are the closed words of UpgradeDetail.Error: what stopped a run.
// "interrupted", "link_moved" and "from_not_kept" are ends of a run that a unit took up again (10.11.4): its tries ran out, the link names
// neither of its releases, or the release it came from is not kept. The words that start with os_ are the classes of failure of an os
// run, one for each exit code of apply-debs.sh from 10 to 15 (p6-ops 7.3).
func UpgradeErrors() []string {
	return []string{
		"min_from", "not_newer", "no_space", "node_not_ready", "no_backup", "no_kek", "bad_bundle", "no_node_bundle", "node_failed", "node_timeout",
		"too_soon", "image_refused", "host_failed", "stack_failed", "unhealthy", "notes_failed", "not_kept", "failed", "abandoned",
		"interrupted", "link_moved", "from_not_kept",
		"os_interrupted", "os_held", "os_missing", "os_host_newer", "os_script_failed", "os_unfinished",
	}
}

// RollbackClosed are the words of the way back being closed (10.9 item 5), besides "open".
func RollbackClosed() []string {
	return []string{"no_previous", "not_kept", "min_code", "below_min_version", "below_nodes"}
}

// SafeRestoreLine says the two values of a restore line are what the host tool writes: a release name and a timestamp.
func SafeRestoreLine(rel, until string) bool {
	if !release.ValidName(rel) {
		return false
	}
	_, err := time.Parse(TimeLayout, until)
	return err == nil
}

func inList(s string, l []string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// Map is the detail as the record carries it: only the fields that are set, so an os run has no from and a plain run no stopped_node.
func (d UpgradeDetail) Map() map[string]any {
	m := map[string]any{"class": d.Class}
	str := func(k, v string) {
		if v != "" {
			m[k] = v
		}
	}
	str("from", d.From)
	str("to", d.To)
	if d.ManifestVersion != 0 {
		m["manifest_version"] = d.ManifestVersion
	}
	for k, v := range map[string]int64{"code": d.Code, "schema": d.Schema, "min_code": d.MinCode} {
		if v != 0 {
			m[k] = v
		}
	}
	for k, v := range d.Steps {
		m["step_"+k] = v
	}
	str("stopped_node", d.StoppedNode)
	str("error", d.Error)
	str("releases", strings.Join(d.Releases, " "))
	str("rollback", d.Rollback)
	str("rollback_to", d.RollbackTo)
	str("restore_until", d.RestoreUntil)
	for k, v := range map[string]bool{"rolled_back": d.RolledBack, "nodes_only": d.NodesOnly, "reboot_required": d.RebootRequired, "install": d.Install} {
		if v {
			m[k] = true
		}
	}
	return m
}

// Check judges the detail against the closed lists, so a typo in the host tool is an error of the host tool and never a row.
func (d UpgradeDetail) Check() error {
	if d.Class != "panel" && d.Class != "os" {
		return fmt.Errorf("opsrec: upgrade class %q is not panel or os", d.Class)
	}
	if d.Error != "" && !inList(d.Error, UpgradeErrors()) {
		return fmt.Errorf("opsrec: %q is not a word of an upgrade error", d.Error)
	}
	if d.Rollback != "" && d.Rollback != "open" && !inList(d.Rollback, RollbackClosed()) {
		return fmt.Errorf("opsrec: %q is not a word of a rollback", d.Rollback)
	}
	// These two end in a command line that an operator runs as root (the page of 10.7), so they are a release name and a timestamp or nothing.
	if d.RollbackTo != "" && !release.ValidName(d.RollbackTo) {
		return fmt.Errorf("opsrec: %q is not a release name", d.RollbackTo)
	}
	if d.RestoreUntil != "" {
		if _, err := time.Parse(TimeLayout, d.RestoreUntil); err != nil {
			return fmt.Errorf("opsrec: restore_until is not a time")
		}
	}
	for k, v := range d.Steps {
		if !inList(k, UpgradeSteps()) {
			return fmt.Errorf("opsrec: %q is not a step of an upgrade", k)
		}
		if v != StepPending && v != StepRunning && v != StepOK && v != StepFailed {
			return fmt.Errorf("opsrec: %q is not a state of a step", v)
		}
	}
	return nil
}
