package hostops

import (
	"errors"
	"strings"
)

// The exit codes of `ctrlz os upgrade`, those of apply-debs.sh and of `ctrlz-node upgrade os` (p6-ops 7.3). Any other failure is 1.
const (
	ExitOSInterrupted = 10 // dpkg holds a package unfinished; no package of the set was installed
	ExitOSHeld        = 11 // a package the set would upgrade is held; no package of the set was installed
	ExitOSMissing     = 12 // the set needs a package the host does not have; no package of the set was installed
	ExitOSNewer       = 13 // the host is newer than the set in a package it depends on; no package of the set was installed
	ExitOSScript      = 14 // a maintainer script failed; the set is not installed
	ExitOSInstall     = 15 // the upgrade did not finish for another reason, or a repair had nothing to hand to apt
)

// OSError is a failure of the script that has an exit code of its own.
type OSError struct {
	Code int
	text string
}

func (e *OSError) Error() string { return e.text }

// osFailure is what the command says after the script failed with err. upgrade is the command of this run without --repair, and
// repair says whether this run had it. The words are those of the nodes (internal/upgrade of the Node repository).
func osFailure(err error, upgrade string, repair bool) error {
	withRepair := upgrade + " --repair"
	again := upgrade
	if repair {
		again = withRepair
	}
	code := ExitCode(err)
	var text string
	switch code {
	case ExitOSInterrupted:
		text = "dpkg was interrupted before this run; nothing was installed. Run the commands above, if there are any, then: " + withRepair
		if repair {
			text = "the repair could not finish with this set, and no package of it was installed. Do what is said above, then: " + withRepair
		}
	case ExitOSHeld:
		text = "a package of the set is held; no package of the set was installed. Run the command above, then: " + again
	case ExitOSMissing:
		text = "the set needs a package this host does not have; no package of the set was installed. After the commands above, if there are any, run: " + again
	case ExitOSNewer:
		text = "this host is newer than the set in a package the set depends on; no package of the set was installed. Take a set built after the host's updates"
	case ExitOSScript:
		text = "a maintainer script failed; the set is not recorded as installed. Fix what the script reports, then: " + withRepair
	case ExitOSInstall:
		// Also the repair that found nothing to hand to apt, so it does not say that apt ran.
		text = "the upgrade did not finish; the host may be partly changed and the set is not recorded as installed. Do what is said above, then: " + withRepair
	default:
		return errors.New("the install of the packages failed; see the messages above")
	}
	return &OSError{Code: code, text: text}
}

// osErrorWord is the closed word of the run row for a failure of the script: the class of it, never apt's text.
func osErrorWord(failure error) string {
	var x *OSError
	if !errors.As(failure, &x) {
		return "failed"
	}
	switch x.Code {
	case ExitOSInterrupted:
		return "os_interrupted"
	case ExitOSHeld:
		return "os_held"
	case ExitOSMissing:
		return "os_missing"
	case ExitOSNewer:
		return "os_host_newer"
	case ExitOSScript:
		return "os_script_failed"
	case ExitOSInstall:
		return "os_unfinished"
	}
	return "failed"
}

// command is the command of this upgrade without --repair, as the sentences above give it back to the operator: with the file as it
// was typed, quoted where a shell would read it as more than one word.
func (c OSUpgradeConfig) command() string {
	return "sudo ctrlz os upgrade " + shellWord(c.Archive)
}

func shellWord(s string) string {
	plain := func(r rune) bool {
		return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._/+-=:@,", r)
	}
	if s != "" && strings.IndexFunc(s, func(r rune) bool { return !plain(r) }) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
