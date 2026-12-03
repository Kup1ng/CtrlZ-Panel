package geoip

import (
	"runtime/debug"

	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
)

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
//
// Every read of a mapped file goes through here, and the file belongs to a worker that can truncate
// it in place. A page read past the new end is a SIGBUS, which the runtime turns into a fatal throw
// that no recover sees, unless the goroutine asks for a panic on a fault. With it the fault is a
// runtime error like any other and the caller answers "unknown" (the library documents that the
// mapped file must not be rewritten, and nothing here can make the worker keep to that).
func runKept(fn func()) (panicked bool) {
	return safego.Run(nil, unitOpen, func() {
		defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
		fn()
	})
}
