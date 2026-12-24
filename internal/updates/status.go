package updates

import (
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The states of a class row (3.2 item 4), as the status page shows them.
const (
	stateNever   = "never"
	stateOK      = "ok"
	stateFailing = "failing"
	stateStale   = "stale"
	stateOff     = "off"
)

// stateOf judges a class row. The order is the page's: a switched-off class says off whatever else is true; a class past the matrix's age is
// stale even while it also fails, because stale is the critical word and a failing source is its likely cause; a class with a failure in a
// row is failing; one that never had a success is never.
//
// Stale is judged from the last success and never from the start of the worker: a class that never succeeded has no age, so a fresh
// install is not critical before it has had a chance (6.6 counts "past the matrix's age").
func stateOf(spec Spec, st store.UpdateClass, now time.Time) string {
	switch {
	case !st.Enabled:
		return stateOff
	case st.LastOKAt != nil && spec.StaleAfter > 0 && now.Sub(*st.LastOKAt) > spec.StaleAfter:
		return stateStale
	case st.Failures > 0:
		return stateFailing
	case st.LastOKAt == nil:
		return stateNever
	}
	return stateOK
}

// outcome is what one try of a class, or one imported file, came to.
type outcome struct {
	// code is the failure code, empty for a success.
	code Code
	// held is the reason of a held import: not a failure, the content waits for a person.
	held string
	// version is the active version after a success that changed it, 0 to leave the row's.
	version int64
	// staged is the version of a bundle that was staged, and tag its tag: they clear an available release that this bundle is.
	staged int64
	// setAvailable says available is the new value of available_version: the newest release the source knows that the panel does not hold,
	// or empty for none.
	setAvailable bool
	available    string
	tag          string
	// unchanged says an imported file was answered Unchanged: nothing was applied, so only the try time and the available release are
	// touched. A success would close update_failed and update_stale and clear a held note for a class that was not fed.
	unchanged bool
	// scheduled says the try was the scheduler's, so the next try is set from the interval or the backoff; an imported file leaves it.
	scheduled bool
	// empty says the fetch asked no source (p6-ops 6.7): neither a success nor a failure.
	empty emptyRun
}

// emptyRun is why a fetch asked no source.
type emptyRun uint8

const (
	emptyNoSource emptyRun = iota + 1
	emptyNothingDue
)

// answer is the word an operator's fetch request is answered with, empty for a success.
func (o outcome) answer() string {
	switch o.empty {
	case emptyNoSource:
		return string(CodeNoSource)
	case emptyNothingDue:
		return resultNothingDue
	}
	return string(o.code)
}

// applyEmpty writes a run that asked no source: the try and the next one move, and the last success, the failures and the note stay.
// The state is judged by age as always, so a class that is fed by nothing turns stale at the matrix's age.
func applyEmpty(spec Spec, st store.UpdateClass, o outcome, now time.Time) store.UpdateClass {
	if o.scheduled {
		next := now.Add(spec.Interval)
		st.NextTryAt = &next
	}
	switch {
	case o.empty == emptyNoSource && st.LastError != string(CodeHeld):
		// A version that waits for a person keeps `held`: the page shows its reason only beside that word, and it is what the
		// person can act on.
		st.LastError = string(CodeNoSource)
	case o.empty == emptyNothingDue && st.LastError == string(CodeNoSource):
		// A source is on again, so the word is no longer true.
		st.LastError = ""
	}
	st.State = stateOf(spec, st, now)
	return st
}

// applyOutcome writes the result of a try into the class row and sets the state. A success clears the failures and the error; a held
// import is a success that carries its reason in the note (CAT's approval page is the way out, 6.4); a failure counts and sets the backoff
// of 6.6 (15 minutes, 1 hour, 6 hours, then the interval).
func applyOutcome(spec Spec, st store.UpdateClass, o outcome, now time.Time) store.UpdateClass {
	t := now
	st.LastTryAt = &t
	if o.empty != 0 {
		return applyEmpty(spec, st, o, now)
	}
	if o.setAvailable {
		st.AvailableVersion = o.available
	}
	if o.unchanged {
		if n := availableNumber(st.AvailableVersion); n > 0 && n <= o.staged && spec.Class != ClassOS {
			st.AvailableVersion = ""
		}
		st.State = stateOf(spec, st, now)
		return st
	}
	if o.code != "" {
		st.Failures++
		st.LastError = string(o.code)
		if o.scheduled {
			next := now.Add(backoff(st.Failures, spec.Interval))
			st.NextTryAt = &next
		}
	} else {
		st.Failures = 0
		st.LastError = ""
		st.AvailableNote = ""
		st.LastOKAt = &t
		if o.held != "" {
			st.LastError = string(CodeHeld)
			st.AvailableNote = o.held
		}
		if o.version > 0 {
			v := o.version
			st.ActiveVersion = &v
		}
		if o.scheduled {
			next := now.Add(spec.Interval)
			st.NextTryAt = &next
		}
	}
	if o.code == "" {
		// A staged os set is offered to the nodes and says nothing of the panel host, which clears the release when it has installed it
		// (hostclass.go); the other classes are installed by the import.
		if n := availableNumber(st.AvailableVersion); n > 0 && n <= o.staged && spec.Class != ClassOS {
			st.AvailableVersion = ""
		}
		if o.tag != "" && st.AvailableVersion == o.tag {
			st.AvailableVersion = ""
		}
	}
	st.State = stateOf(spec, st, now)
	return st
}

// due says the scheduler should try the class now: it is on, it has a source, and its next try is unset or passed. A class that is off is
// not tried by the clock; `fetch now` of the admin does not ask this.
func due(st store.UpdateClass, now time.Time) bool {
	if !st.Enabled || !st.Online {
		return false
	}
	return st.NextTryAt == nil || !st.NextTryAt.After(now)
}
