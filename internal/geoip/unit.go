package geoip

import "github.com/Kup1ng/CtrlZ-Panel/internal/safego"

// unit names the pieces of work whose panic safego keeps (a closed set, so a log line can say it).
type unit string

const (
	unitOpen   unit = "geoip_open"
	unitLookup unit = "geoip_lookup"
	unitReload unit = "geoip_reload"
	unitClose  unit = "geoip_close"
)

// Valid reports membership.
func (u unit) Valid() bool {
	switch u {
	case unitOpen, unitLookup, unitReload, unitClose:
		return true
	}
	return false
}

// runKept runs fn and reports whether it panicked. Nothing is logged here: the caller knows
// what the work was and says it.
func runKept(fn func()) (panicked bool) { return safego.Run(nil, unitOpen, fn) }
