package updates

import "time"

// SetBeat makes the lease beat of e a short one, so the tests of the external package see a lost lease in milliseconds.
func SetBeat(e *Engine, d time.Duration) { e.beat = d }

// SetLeaseLen makes e believe its lease is d long, so a test sees a store that stalls past the lease in milliseconds.
func SetLeaseLen(e *Engine, d time.Duration) { e.leaseLen = d }
