package updates

import "time"

// SetBeat makes the lease beat of e a short one, so the tests of the external package see a lost lease in milliseconds.
func SetBeat(e *Engine, d time.Duration) { e.beat = d }
